"""Batch processing, plugin manager and settings workspaces."""
from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QInputDialog, QLabel,
                               QLineEdit, QListWidget, QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea,
                               QSpinBox, QSplitter, QTextBrowser, QVBoxLayout, QWidget)

from dft.gui.widgets import DataTable, confirm, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox


class BatchWorkspace(Workspace):
    title = "Batch processing"
    subtitle = "Run saved workflows over many evidence items; every run is recorded with tool versions and settings"
    topics = ("evidence", "cases", "workflows")

    def __init__(self, state, main):
        super().__init__(state, main)
        from dft.automation.workflows import WorkflowStore
        self.ws = WorkflowStore(state.db)
        lay = vbox(self)
        sp = QSplitter()
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(QLabel("<b>Workflows</b>"))
        self.flows = QListWidget()
        self.flows.currentItemChanged.connect(self._show)
        ll.addWidget(self.flows)
        row = QHBoxLayout()
        for text, fn in (("New / save as...", self.save_as), ("Delete", self.delete), ("Import JSON", self.import_json)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
        ll.addLayout(row)
        ll.addWidget(QLabel("<b>Evidence</b> (none selected = all items in the case)"))
        self.evs = QListWidget()
        self.evs.setSelectionMode(QListWidget.MultiSelection)
        ll.addWidget(self.evs)
        sp.addWidget(left)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(QLabel("<b>Definition</b> (JSON - actions: verify, module, auto, report)"))
        self.defn = QPlainTextEdit()
        f = self.defn.font()
        f.setFamily("monospace")
        self.defn.setFont(f)
        rl.addWidget(self.defn, 1)
        run = QPushButton("Run workflow on current case")
        run.setObjectName("Primary")
        run.clicked.connect(self.run)
        rl.addWidget(run, alignment=Qt.AlignRight)
        self.log = DataTable(title="Last run", columns=["step", "action", "target", "module", "status", "analysis_id", "detail"])
        self.log.view.doubleClicked.connect(self._open)
        rl.addWidget(self.log, 1)
        sp.addWidget(right)
        sp.setSizes([360, 900])
        lay.addWidget(sp, 1)

    def refresh(self):
        cur = self.flows.currentItem().text() if self.flows.currentItem() else None
        self.flows.clear()
        for w in self.ws.list():
            it = QListWidgetItem(w["name"] + ("  (preset)" if w["builtin"] else ""))
            it.setData(Qt.UserRole, w["name"])
            self.flows.addItem(it)
            if it.text() == cur:
                self.flows.setCurrentItem(it)
        if not self.flows.currentItem() and self.flows.count():
            self.flows.setCurrentRow(0)
        self.evs.clear()
        if self.state.case_id:
            from dft.evidence.manager import EvidenceManager
            for e in EvidenceManager(self.state.db).list(self.state.case_id):
                it = QListWidgetItem(f"{e['id']} - {e['name']} [{e['evidence_type']}]")
                it.setData(Qt.UserRole, e["id"])
                self.evs.addItem(it)

    def _show(self, it, _=None):
        if it:
            self.defn.setPlainText(json.dumps(self.ws.get(it.data(Qt.UserRole)), indent=2))

    def _parse(self):
        from dft.automation.workflows import validate
        try:
            return validate(json.loads(self.defn.toPlainText()), self.state.registry)
        except Exception as e:
            error(self, f"Invalid workflow: {e}")
            return None

    def save_as(self):
        d = self._parse()
        if d is None:
            return
        name, ok = QInputDialog.getText(self, "Save workflow", "Name:")
        if ok and name.strip():
            try:
                self.ws.save(name.strip(), d)
            except Exception as e:
                return error(self, str(e))
            self.refresh()

    def delete(self):
        it = self.flows.currentItem()
        if it and not it.text().endswith("(preset)") and confirm(self, "Delete", f"Delete workflow {it.data(Qt.UserRole)}?"):
            self.ws.delete(it.data(Qt.UserRole))
            self.refresh()

    def import_json(self):
        p, _ = QFileDialog.getOpenFileName(self, "Import workflow", "", "JSON (*.json)")
        if p:
            self.defn.setPlainText(Path(p).read_text())

    def run(self):
        cid = self.state.case_id
        if not cid:
            return error(self, "Select an investigation first.")
        d = self._parse()
        if d is None:
            return
        evs = [i.data(Qt.UserRole) for i in self.evs.selectedItems()] or None
        name = self.flows.currentItem().data(Qt.UserRole) if self.flows.currentItem() else "ad-hoc"
        from dft.automation.workflows import run_workflow
        db = self.state.db

        def done(s):
            self.log.set_rows(s["steps"], ["step", "action", "target", "module", "status", "analysis_id", "detail"])
            for t in ("analyses", "evidence", "reports"):
                self.state.data_changed.emit(t)
            self.notify(f"Workflow '{name}': {s['ok']} ok, {s['failed']} failed in {s['seconds']}s", "error" if s["failed"] else "info")
        self.main.run_task(Task(f"Workflow {name}", lambda progress=None, cancelled=None: run_workflow(
            db, cid, d, evs, progress, cancelled, name=name)), done)

    def _open(self, *_):
        r = self.log.current_row()
        if r and r.get("analysis_id"):
            self.main.open_analysis(r["analysis_id"])


class PluginsWorkspace(Workspace):
    title = "Plugin manager"
    subtitle = "Built-in and third-party analysis modules, dependency status and load errors"
    topics = ("plugins",)

    def __init__(self, state, main):
        super().__init__(state, main)
        lay = vbox(self)
        bar = QHBoxLayout()
        for text, fn in (("Reload plugins", self.reload), ("Open user plugin folder", self.open_dir), ("Install plugin file...", self.install),
                         ("Developer guide", self.guide)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            bar.addWidget(b)
        bar.addStretch()
        lay.addLayout(bar)
        sp = QSplitter(Qt.Vertical)
        self.table = DataTable(columns=["name", "title", "version", "category", "available", "sandbox", "network", "inputs", "source"])
        self.table.view.selectionModel().currentRowChanged.connect(lambda *_: self._details())
        sp.addWidget(self.table)
        self.detail = QTextBrowser()
        sp.addWidget(self.detail)
        sp.setSizes([420, 280])
        lay.addWidget(sp, 1)

    def refresh(self):
        reg = self.state.registry
        rows = [{"name": m.name, "title": m.title, "version": m.version, "category": m.category, "available": m.available(),
                 "sandbox": m.sandbox, "network": m.needs_network, "inputs": ", ".join(m.input_types), "source": reg.sources.get(m.name)}
                for m in sorted(reg.list(), key=lambda m: (m.category, m.name))]
        self.table.set_rows(rows, ["name", "title", "version", "category", "available", "sandbox", "network", "inputs", "source"])
        self._details()

    def _details(self):
        from html import escape
        reg = self.state.registry
        r = self.table.current_row()
        errs = "".join(f"<li><b>{escape(e['source'])}</b>: {escape(e['error'])}</li>" for e in reg.load_errors)
        head = f"<h3>Load errors</h3><ul>{errs}</ul>" if errs else "<p>All plugins loaded without errors.</p>"
        if not r:
            self.detail.setHtml(head)
            return
        d = reg.get(r["name"]).describe()
        deps = "".join(f"<tr><td>{escape(x['name'])}</td><td>{'OK ' + escape(str(x.get('version', ''))) if x['ok'] else '<b>missing</b> - ' + escape(x.get('install', ''))}"
                       f"</td><td>{'required' if x['required'] else 'optional'}</td></tr>" for x in d["dependencies"])
        opts = "".join(f"<tr><td>{escape(o['name'])}</td><td>{escape(o['type'])}</td><td>{escape(str(o['default']))}</td><td>{escape(o['help'])}</td></tr>"
                       for o in d["options"])
        self.detail.setHtml(f"<h3>{escape(d['title'])} <small>{escape(d['name'])} v{escape(d['version'])} by {escape(d['author'])}</small></h3>"
                            f"<p>{escape(d['description'])}</p><p>Inputs: {escape(', '.join(d['input_types']))} · Outputs: "
                            f"{escape(', '.join(d['output_types']))}</p><h4>Dependencies</h4><table cellpadding=3>{deps or '<tr><td>none</td></tr>'}</table>"
                            f"<h4>Options</h4><table cellpadding=3>{opts or '<tr><td>none</td></tr>'}</table>{head}")

    def reload(self):
        self.state.reload_plugins()
        self.notify(f"{len(self.state.registry.modules)} modules loaded, {len(self.state.registry.load_errors)} errors")

    def open_dir(self):
        from dft.core.config import user_plugin_dir
        d = user_plugin_dir()
        d.mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(d)))

    def install(self):
        from dft.core.config import user_plugin_dir
        p, _ = QFileDialog.getOpenFileName(self, "Install plugin", "", "Python plugin (*.py)")
        if not p:
            return
        src = Path(p).read_text(encoding="utf-8", errors="replace")
        if not confirm(self, "Install plugin", f"Plugins run with your user privileges (parsers additionally inside the sandbox).\n"
                       f"Only install code you trust.\n\nInstall {Path(p).name} ({len(src):,} characters)?"):
            return
        d = user_plugin_dir()
        d.mkdir(parents=True, exist_ok=True)
        (d / Path(p).name).write_text(src, encoding="utf-8")
        from dft.database.audit import audit
        import hashlib
        audit(self.state.db, "plugin.installed", {"file": Path(p).name, "sha256": hashlib.sha256(src.encode()).hexdigest()})
        self.reload()

    def guide(self):
        from dft.core.config import package_data_dir
        doc = Path(__file__).resolve().parents[4] / "docs" / "PLUGIN_DEVELOPMENT.md"
        if doc.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(doc)))
        else:
            QMessageBox.information(self, "Plugin development", "See docs/PLUGIN_DEVELOPMENT.md in the DFT repository.")


class AppearanceBox(QGroupBox):
    """Theme, accent colour, text size, density, font and corners - applied immediately."""

    def __init__(self, page):
        super().__init__("Appearance (applies immediately)")
        from PySide6.QtWidgets import QButtonGroup
        from dft.gui.theme import ACCENTS, CORNERS, DENSITIES, FONTS, SIZES, THEMES, colors
        self.page = page
        f = QFormLayout(self)
        self.theme = QComboBox()
        self.theme.addItems(list(THEMES))
        self.theme.setToolTip("terminal: graphite with a small accent · dark: blue/violet · light")
        f.addRow("Theme", self.theme)
        row = QHBoxLayout()
        row.setSpacing(8)
        self.swatches = QButtonGroup(self)
        self.swatches.setExclusive(True)
        for name, pair in ACCENTS.items():
            b = QPushButton()
            b.setObjectName("Swatch")
            b.setCheckable(True)
            b.setProperty("accent", name)
            b.setToolTip(name)
            if pair:
                b.setStyleSheet(f"QPushButton#Swatch {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {pair[0]}, "
                                f"stop:1 {pair[1]}); }}")
            else:
                b.setText("auto")
                b.setStyleSheet("QPushButton#Swatch { min-width: 44px; max-width: 44px; border-radius: 11px; font-size: 10px; }")
            self.swatches.addButton(b)
            row.addWidget(b)
        row.addStretch()
        f.addRow("Accent colour", row)
        self.size = QComboBox()
        self.size.addItems(list(SIZES))
        f.addRow("Text size", self.size)
        self.density = QComboBox()
        self.density.addItems(list(DENSITIES))
        self.density.setToolTip("compact fits more rows and buttons on screen; spacious is easier to click")
        f.addRow("Density", self.density)
        self.font = QComboBox()
        self.font.addItems(["theme default", *FONTS])
        f.addRow("Font", self.font)
        self.corners = QComboBox()
        self.corners.addItems(["theme default", *CORNERS])
        f.addRow("Corners", self.corners)
        self.blink = QCheckBox("Blinking cursor in the logo (terminal theme)")
        f.addRow("", self.blink)
        reset = QPushButton("Reset appearance")
        reset.clicked.connect(self.reset)
        note = QLabel("Charts and code colours on pages that are already open update when they next refresh.")
        note.setObjectName("Muted")
        note.setWordWrap(True)
        f.addRow(reset, note)
        self._loading = False
        for w in (self.theme, self.size, self.density, self.font, self.corners):
            w.currentTextChanged.connect(self.changed)
        self.blink.toggled.connect(self.changed)
        self.swatches.buttonClicked.connect(self.changed)

    def load(self, settings):
        self._loading = True
        self.theme.setCurrentText(settings.get("theme") or "terminal")
        acc = settings.get("ui_accent") or "theme default"
        for b in self.swatches.buttons():
            b.setChecked(b.property("accent") == acc)
        self.size.setCurrentText(settings.get("ui_size") or "normal")
        self.density.setCurrentText(settings.get("ui_density") or "comfortable")
        self.font.setCurrentText(settings.get("ui_font") or "theme default")
        self.corners.setCurrentText(settings.get("ui_corners") or "theme default")
        self.blink.setChecked(bool(settings.get("ui_cursor_blink", True)))
        self._loading = False

    def values(self) -> dict:
        b = self.swatches.checkedButton()
        return {"theme": self.theme.currentText(), "ui_accent": b.property("accent") if b else "theme default",
                "ui_size": self.size.currentText(), "ui_density": self.density.currentText(), "ui_font": self.font.currentText(),
                "ui_corners": self.corners.currentText(), "ui_cursor_blink": self.blink.isChecked()}

    def changed(self, *_):
        if self._loading:
            return
        db = self.page.state.db
        for k, v in self.values().items():
            db.set_setting(k, v)
        self.page.main.apply_appearance()

    def reset(self):
        from dft.gui.theme import DEFAULT_PREFS
        self.load(DEFAULT_PREFS)
        self.changed()


class SettingsWorkspace(Workspace):
    title = "Settings"
    subtitle = "Investigator details, evidence handling, sandbox limits, rule folders and optional integrations"
    topics = ()

    FIELDS = [
        ("Investigator", [("investigator_name", "Investigator name", "str"), ("investigator_org", "Organization", "str"),
                          ("default_timezone", "Default display timezone", "str")]),
        ("Evidence handling", [("copy_threshold_bytes", "Copy files up to (MiB); larger files are referenced read-only in place", "mib")]),
        ("Parser sandbox", [("sandbox_parsers", "Run parsers in sandbox process", "bool"), ("sandbox_memory_limit_mb", "Memory limit (MB)", "int"),
                            ("sandbox_cpu_seconds", "CPU time limit (s)", "int"), ("max_table_rows", "Max rows per result table", "int")]),
        ("Rules & plugins", [("yara_rule_dirs", "Extra YARA rule folders (one per line)", "list"), ("plugin_dirs", "Extra plugin folders (one per line)", "list")]),
        ("Memory analysis", [("volatility_allow_symbol_download", "Allow Volatility to download symbol tables (contacts Microsoft / remote ISF servers)", "bool")]),
        ("Reverse engineering", [("ghidra_install_dir", "Ghidra install folder (blank = auto-detect)", "str")]),
        ("VM sandbox for dynamic analysis (the sample EXECUTES inside this VM; it is reverted after every run)",
         [("vm_libvirt_uri", "libvirt connection", "str"), ("vm_domain", "VM name", "str"), ("vm_snapshot", "Clean snapshot name", "str"),
          ("vm_run_seconds", "Run time per sample (s)", "int"), ("vm_run_as_user", "Run as interactive user (blank = SYSTEM)", "str"),
          ("vm_capture_network", "Capture network traffic in the guest (pktmon)", "bool"),
          ("vm_collect_sysmon", "Collect Sysmon events (if installed in the guest)", "bool"),
          ("vm_allow_network", "DANGEROUS: allow runs on a VM whose network is not isolated", "bool")]),
        ("Optional threat intelligence (disabled unless a key is set; every lookup needs your approval)",
         [("ti_virustotal_api_key", "VirusTotal API key", "secret"), ("ti_abuseipdb_api_key", "AbuseIPDB API key", "secret"),
          ("ti_otx_api_key", "AlienVault OTX API key", "secret")]),
    ]

    def __init__(self, state, main):
        super().__init__(state, main)
        lay = vbox(self)
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        inner = QWidget()
        il = QVBoxLayout(inner)
        self.w = {}
        self.appearance = AppearanceBox(self)
        il.addWidget(self.appearance)
        for group, fields in self.FIELDS:
            g = QGroupBox(group)
            f = QFormLayout(g)
            for key, label, typ in fields:
                if typ == "bool":
                    w = QCheckBox()
                elif typ in ("int", "mib"):
                    w = QSpinBox()
                    w.setRange(0, 2_000_000_000)
                    if typ == "mib":
                        w.setSuffix(" MiB")
                elif isinstance(typ, list):
                    w = QComboBox()
                    w.addItems(typ)
                elif typ == "list":
                    w = QPlainTextEdit()
                    w.setFixedHeight(60)
                else:
                    w = QLineEdit()
                    if typ == "secret":
                        w.setEchoMode(QLineEdit.Password)
                        w.setPlaceholderText("not set")
                f.addRow(label, w)
                self.w[key] = (typ, w)
            il.addWidget(g)
        mg = QGroupBox("Database maintenance")
        ml = QHBoxLayout(mg)
        for text, fn in (("Back up database...", self.backup), ("Restore database...", self.restore), ("Integrity check", self.check),
                         ("Open data folder", self.open_data)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            ml.addWidget(b)
        il.addWidget(mg)
        self.paths = QLabel()
        self.paths.setObjectName("Muted")
        self.paths.setTextInteractionFlags(Qt.TextSelectableByMouse)
        il.addWidget(self.paths)
        il.addStretch()
        sc.setWidget(inner)
        lay.addWidget(sc, 1)
        save = QPushButton("Save settings")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        lay.addWidget(save, alignment=Qt.AlignRight)

    def refresh(self):
        s = self.state.settings()
        self.appearance.load(s)
        for k, (typ, w) in self.w.items():
            v = s.get(k)
            if typ == "bool":
                w.setChecked(bool(v))
            elif typ == "int":
                w.setValue(int(v or 0))
            elif typ == "mib":
                w.setValue(int(v or 0) // (1 << 20))
            elif isinstance(typ, list):
                w.setCurrentText(str(v))
            elif typ == "list":
                w.setPlainText("\n".join(v or []))
            else:
                w.setText(str(v or ""))
        from dft.core.config import data_home, database_path, user_plugin_dir
        self.paths.setText(f"Data folder: {data_home()}\nDatabase: {database_path()}\nUser plugins: {user_plugin_dir()}")

    def save(self):
        from dft.database.audit import audit
        old = self.state.settings()
        changed = {}
        for k, (typ, w) in self.w.items():
            if typ == "bool":
                v = w.isChecked()
            elif typ == "int":
                v = w.value()
            elif typ == "mib":
                v = w.value() << 20
                if (old.get(k) or 0) >> 20 == w.value():
                    v = old.get(k)
            elif isinstance(typ, list):
                v = w.currentText()
            elif typ == "list":
                v = [x.strip() for x in w.toPlainText().splitlines() if x.strip()]
            else:
                v = w.text().strip()
            if k == "default_timezone" and v:
                from dft.core.timeutil import get_zone
                if get_zone(v) is None:
                    return error(self, f"Unknown timezone {v}")
            if k == "vm_allow_network" and v and not old.get(k) and not confirm(
                    self, "Allow non-isolated VM network",
                    "With this enabled, samples may run on a VM that can reach your LAN or the internet. Worms and ransomware "
                    "can then spread to other machines and malware can contact real attacker infrastructure.\n\n"
                    "Enable anyway?"):
                w.setChecked(False)
                continue
            if v != old.get(k):
                self.state.db.set_setting(k, v)
                changed[k] = "********" if "api_key" in k and v else v
        if changed:
            audit(self.state.db, "settings.changed", changed)
            self.state.data_changed.emit("settings")
            if "plugin_dirs" in changed or "yara_rule_dirs" in changed:
                self.state.reload_plugins()
        self.notify(f"{len(changed)} setting(s) saved")

    def backup(self):
        p, _ = QFileDialog.getSaveFileName(self, "Back up database", "dft-backup.sqlite3")
        if p:
            self.state.db.backup(p)
            self.notify(f"Backup written to {p}")

    def restore(self):
        p, _ = QFileDialog.getOpenFileName(self, "Restore database")
        if p and confirm(self, "Restore", "Replace the current database with this backup? The current database is overwritten."):
            try:
                self.state.db.restore(p)
            except Exception as e:
                return error(self, str(e))
            self.state.data_changed.emit("cases")
            self.notify("Database restored")

    def check(self):
        r = self.state.db.integrity_check()
        (QMessageBox.information if r["ok"] else QMessageBox.warning)(
            self, "Integrity check", f"SQLite: {r['sqlite']}\nForeign keys: {'ok' if not r['foreign_keys'] else r['foreign_keys']}\n"
            f"Audit chain: {'verified' if r['audit_chain']['ok'] else 'BROKEN'} ({r['audit_chain']['entries']} entries)\n"
            f"Custody chain: {'verified' if r['custody_chain']['ok'] else 'BROKEN'} ({r['custody_chain']['entries']} entries)")

    def open_data(self):
        from dft.core.config import data_home
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(data_home())))
