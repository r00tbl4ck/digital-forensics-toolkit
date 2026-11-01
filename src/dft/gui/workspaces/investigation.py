"""Timeline, IOC manager, global search, reports and activity log workspaces."""
from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCharts import QBarCategoryAxis, QBarSeries, QBarSet, QChart, QValueAxis
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFormLayout, QGroupBox, QHBoxLayout, QInputDialog, QLabel,
                               QLineEdit, QListWidget, QMessageBox, QPushButton, QSpinBox, QSplitter, QTabWidget, QTextBrowser,
                               QVBoxLayout, QWidget)

from dft.gui.theme import colors
from dft.gui.widgets import DataTable, confirm, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox
from dft.gui.workspaces.dashboard import chart_view, style_axes


# ------------------------------------------------------------------ timeline
class TimelineWorkspace(Workspace):
    title = "Timeline"
    subtitle = "Unified, correlated case timeline. Original timestamps, precision and timezone notes are preserved."
    topics = ("analyses", "timeline", "cases")
    needs_case = True

    def __init__(self, state, main):
        super().__init__(state, main)
        from dft.modules.timeline.engine import Timeline
        self.tl = Timeline(state.db)
        lay = vbox(self)
        f = QHBoxLayout()
        self.start = QLineEdit()
        self.start.setPlaceholderText("from (UTC, e.g. 2024-06-10 or 2024-06-10T05:00:00Z)")
        self.end = QLineEdit()
        self.end.setPlaceholderText("to (UTC)")
        self.text = QLineEdit()
        self.text.setPlaceholderText("contains text...")
        self.source = QComboBox()
        self.evid = QComboBox()
        self.zone = QComboBox()
        self.zone.setEditable(True)
        self.zone.addItems(["UTC", "Europe/Warsaw", "Europe/London", "America/New_York", "America/Los_Angeles", "Asia/Tokyo"])
        self.zone.setToolTip("Display timezone (presentation only - stored values remain UTC with their original representation)")
        self.undated = QCheckBox("include undated")
        self.undated.setChecked(True)
        go = QPushButton("Apply")
        go.setObjectName("Primary")
        go.clicked.connect(self.refresh)
        for w in (self.start, self.end, self.text):
            w.returnPressed.connect(self.refresh)
            f.addWidget(w, 1)
        for w in (QLabel("source"), self.source, QLabel("evidence"), self.evid, QLabel("display tz"), self.zone, self.undated, go):
            f.addWidget(w)
        lay.addLayout(f)
        b = QHBoxLayout()
        self.info = QLabel()
        self.info.setObjectName("Muted")
        b.addWidget(self.info, 1)
        for text, fn in (("Add manual event", self.add_manual), ("Correlate...", self.correlate), ("Around selected", self.around),
                         ("Export CSV", lambda: self.export("csv")), ("Export JSON", lambda: self.export("json"))):
            x = QPushButton(text)
            x.clicked.connect(fn)
            b.addWidget(x)
        lay.addLayout(b)
        sp = QSplitter(Qt.Vertical)
        self.chart_holder = QWidget()
        self.chart_lay = QVBoxLayout(self.chart_holder)
        self.chart_lay.setContentsMargins(0, 0, 0, 0)
        sp.addWidget(self.chart_holder)
        self.tabs = QTabWidget()
        self.table = DataTable(columns=self.COLS)
        self.clusters = DataTable(columns=["start", "end", "count", "sources", "evidence"])
        self.clusters.view.doubleClicked.connect(self._cluster)
        self.tabs.addTab(self.table, "Events")
        self.tabs.addTab(self.clusters, "Correlated clusters")
        sp.addWidget(self.tabs)
        sp.setSizes([220, 600])
        lay.addWidget(sp, 1)

    COLS = ["ts_display", "ts_precision", "source", "artifact", "event_type", "description", "evidence_id", "ts_original", "tz_note",
            "provenance"]

    def _filters(self):
        def norm(s):
            s = s.strip().replace(" ", "T")
            return s or None
        return dict(start=norm(self.start.text()), end=norm(self.end.text()), text=self.text.text().strip() or None,
                    sources=[self.source.currentText()] if self.source.currentIndex() > 0 else None,
                    evidence_ids=[self.evid.currentText()] if self.evid.currentIndex() > 0 else None,
                    include_undated=self.undated.isChecked(), display_zone=self.zone.currentText().strip() or "UTC")

    def refresh(self):
        cid = self.state.case_id
        if not cid:
            self.table.set_rows([])
            self.info.setText("No investigation selected.")
            return
        fac = self.tl.facets(cid)
        for combo, key in ((self.source, "source"), (self.evid, "evidence_id")):
            cur = combo.currentText()
            combo.blockSignals(True)
            combo.clear()
            combo.addItem("(all)")
            combo.addItems([str(v) for v, _ in fac[key] if v])
            i = combo.findText(cur)
            combo.setCurrentIndex(max(0, i))
            combo.blockSignals(False)
        f = self._filters()
        if f["display_zone"] != "UTC":
            from dft.core.timeutil import get_zone
            if get_zone(f["display_zone"]) is None:
                return error(self, f"Unknown timezone {f['display_zone']}")
        rows = self.tl.query(cid, limit=200000, **f)
        self.table.set_rows(rows, self.COLS)
        rng = fac["range"]
        unk = sum(1 for r in rows if r.get("tz_uncertain"))
        self.info.setText(f"{len(rows):,} of {rng['count']:,} events · range {rng['first']} → {rng['last']}"
                          + (f" · {unk} with unknown source offset (shown as recorded)" if unk else ""))
        self._chart(cid, f)

    def _chart(self, cid, f):
        while self.chart_lay.count():
            w = self.chart_lay.takeAt(0).widget()
            if w:
                w.deleteLater()
        ff = {k: v for k, v in f.items() if k not in ("include_undated", "display_zone")}
        hist = self.tl.histogram(cid, **ff)
        if not hist:
            return
        theme = self.state.settings().get("theme", "terminal")
        hist = hist[-120:]
        bs = QBarSet("events")
        bs.setColor(QColor(colors(theme)["accent"]))
        for h in hist:
            bs.append(h["total"])
        ser = QBarSeries()
        ser.append(bs)
        ser.setBarWidth(0.95)
        ch = QChart()
        ch.addSeries(ser)
        ch.setTitle("Event density (UTC buckets)")
        ax = QBarCategoryAxis()
        labels = [h["bucket"] if i % max(1, len(hist) // 12) == 0 else " " * (i % 7 + 1) for i, h in enumerate(hist)]
        ax.append(labels)
        ax.setLabelsAngle(-30)
        ch.addAxis(ax, Qt.AlignBottom)
        ser.attachAxis(ax)
        ay = QValueAxis()
        ay.setLabelFormat("%d")
        ch.addAxis(ay, Qt.AlignLeft)
        ser.attachAxis(ay)
        ch.legend().hide()
        style_axes(ch, theme)
        self.chart_lay.addWidget(chart_view(ch, theme))
        self._hist = hist
        bs.clicked.connect(self._bucket_clicked)

    def _bucket_clicked(self, idx):
        b = self._hist[idx]["bucket"]
        self.table.filter.setText(b)

    def export(self, fmt):
        cid = self.state.case_id
        if not cid:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export timeline", f"{cid}_timeline.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if path:
            Path(path).write_text(self.tl.export(cid, fmt, **self._filters()), encoding="utf-8")
            self.notify(f"Timeline exported to {path}")

    def add_manual(self):
        cid = self.state.case_id
        if not cid:
            return
        ts, ok = QInputDialog.getText(self, "Manual event", "Timestamp (UTC, ISO 8601, e.g. 2024-06-10T05:53:20Z):")
        if not ok or not ts:
            return
        from dft.core.timeutil import parse_iso
        try:
            st = parse_iso(ts.strip())
        except Exception:
            return error(self, "Invalid timestamp")
        desc, ok = QInputDialog.getText(self, "Manual event", "Description:")
        if ok and desc:
            self.tl.add_manual(cid, st.iso(), desc)
            self.state.data_changed.emit("timeline")

    def correlate(self):
        cid = self.state.case_id
        if not cid:
            return
        w, ok = QInputDialog.getInt(self, "Correlate", "Group events from different sources within N seconds:", 300, 1, 86400 * 7)
        if not ok:
            return
        cl = self.tl.correlate(cid, w)
        self.clusters.set_rows([{**c, "sources": ", ".join(c["sources"]), "evidence": ", ".join(c["evidence"])} for c in cl],
                               ["start", "end", "count", "sources", "evidence"])
        self._cl = cl
        self.tabs.setCurrentWidget(self.clusters)
        self.notify(f"{len(cl)} multi-source cluster(s). Temporal proximity is a lead, not proof of causation.")

    def _cluster(self, *_):
        r = self.clusters.current_row()
        if r:
            self.start.setText(r["start"])
            self.end.setText(r["end"])
            self.tabs.setCurrentWidget(self.table)
            self.refresh()

    def around(self):
        r = self.table.current_row()
        if not r or not r.get("id"):
            return
        w, ok = QInputDialog.getInt(self, "Events around", "Window (± seconds):", 600, 1, 86400 * 30)
        if ok:
            res = self.tl.correlate(self.state.case_id, w, pivot_id=r["id"])
            if res:
                ev = res[0]["events"]
                self.table.set_rows(ev, self.COLS)
                self.info.setText(f"{len(ev)} events within ±{w}s of #{r['id']} (sources: {', '.join(res[0]['sources'])}) - Apply to reset")


# ------------------------------------------------------------------ IOCs
class IOCWorkspace(Workspace):
    title = "IOC manager"
    subtitle = "Indicators extracted across all evidence: categorise, correlate, export, optionally enrich"
    topics = ("analyses", "iocs", "cases")

    def __init__(self, state, main):
        super().__init__(state, main)
        from dft.modules.threat_intelligence.manager import IOCManager
        self.im = IOCManager(state.db)
        lay = vbox(self)
        bar = QHBoxLayout()
        self.type = QComboBox()
        self.type.addItem("(all types)")
        self.type.addItems(["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "filename", "filepath", "registry"])
        self.type.currentIndexChanged.connect(self.refresh)
        self.scope = QComboBox()
        self.scope.addItems(["this case", "all cases"])
        self.scope.currentIndexChanged.connect(self.refresh)
        self.q = QLineEdit()
        self.q.setPlaceholderText("search value...")
        self.q.returnPressed.connect(self.refresh)
        bar.addWidget(self.q, 1)
        bar.addWidget(self.type)
        bar.addWidget(self.scope)
        for text, fn in (("Add IOC", self.add), ("Export CSV", lambda: self.export("csv")), ("Export JSON", lambda: self.export("json")),
                         ("Export STIX 2.1", lambda: self.export("stix")), ("Enrich (online)...", self.enrich)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            bar.addWidget(b)
        lay.addLayout(bar)
        sp = QSplitter(Qt.Vertical)
        self.table = DataTable(columns=["ioc_type", "value", "sightings", "evidence_count", "modules", "first_seen", "enrichment", "case_id"])
        self.table.view.selectionModel().currentRowChanged.connect(lambda *_: self._details())
        sp.addWidget(self.table)
        t = QTabWidget()
        self.sight = DataTable(columns=["evidence_id", "module", "analysis_id", "context"])
        self.rel = DataTable(columns=["src", "relation", "dst", "source"])
        self.corr = DataTable(columns=["ioc_type", "value", "n", "evidence", "cases", "modules"])
        t.addTab(self.sight, "Sightings")
        t.addTab(self.rel, "Relationships")
        t.addTab(self.corr, "Cross-evidence / cross-case correlation")
        sp.addWidget(t)
        sp.setSizes([420, 260])
        lay.addWidget(sp, 1)

    def refresh(self):
        cid = self.state.case_id if self.scope.currentIndex() == 0 else None
        if self.scope.currentIndex() == 0 and not cid:
            self.table.set_rows([])
            return
        t = None if self.type.currentIndex() == 0 else self.type.currentText()
        self.table.set_rows(self.im.list(cid, t, self.q.text().strip() or None),
                            ["ioc_type", "value", "sightings", "evidence_count", "modules", "first_seen", "enrichment", "case_id"])
        if cid:
            rel = self.im.relations(cid)
            self.rel.set_rows(rel, list(rel[0].keys()) if rel else ["src", "relation", "dst"])
        self.corr.set_rows(self.im.correlate(cid), ["ioc_type", "value", "n", "evidence", "cases", "modules"])

    def _details(self):
        r = self.table.current_row()
        if r:
            self.sight.set_rows(self.im.sightings(r["id"]), ["evidence_id", "module", "analysis_id", "context"])

    def add(self):
        cid = self.state.case_id
        if not cid:
            return
        t, ok = QInputDialog.getItem(self, "Add IOC", "Type:", ["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256",
                                                                "filename", "filepath", "registry"], 0, False)
        if not ok:
            return
        v, ok = QInputDialog.getText(self, "Add IOC", "Value:")
        if ok and v.strip():
            try:
                self.im.add_manual(cid, t, v.strip())
            except Exception as e:
                return error(self, str(e))
            self.refresh()

    def export(self, fmt):
        cid = self.state.case_id
        if not cid:
            return
        ext = {"stix": "json"}.get(fmt, fmt)
        path, _ = QFileDialog.getSaveFileName(self, "Export IOCs", f"{cid}_iocs{'_stix' if fmt == 'stix' else ''}.{ext}")
        if path:
            Path(path).write_text(self.im.export(cid, fmt), encoding="utf-8")
            self.notify(f"IOCs exported to {path}")

    def enrich(self):
        from dft.modules.threat_intelligence import enrich as E
        cid = self.state.case_id
        if not cid:
            return
        st = self.state.settings()
        provs = E.configured(st)
        if not provs:
            return QMessageBox.information(self, "Enrichment", "No threat-intelligence provider is configured. Enrichment is optional: add "
                                           "an API key for VirusTotal, AbuseIPDB or AlienVault OTX in Settings to enable it.")
        sel = self.table.selected_rows() or self.table.visible_rows()
        plan = E.plan(sel, provs)[:100]
        if not plan:
            return QMessageBox.information(self, "Enrichment", "None of the selected indicators can be sent (private IPs are never sent).")
        listing = "\n".join(f"{p['provider']:10} {p['ioc_type']:7} {p['value']}" for p in plan[:40]) + (f"\n... and {len(plan) - 40} more" if len(plan) > 40 else "")
        m = QMessageBox(QMessageBox.Warning, "Approve external lookup",
                        f"{len(plan)} indicator value(s) will be sent to: {', '.join(sorted({p['host'] for p in plan}))}.\n\n"
                        "Only the indicator values below are transmitted - never files, file contents or case details. "
                        "The approval is recorded in the audit log. Proceed?", QMessageBox.Yes | QMessageBox.No, self)
        m.setDetailedText(listing)
        m.setDefaultButton(QMessageBox.No)
        if m.exec() != QMessageBox.Yes:
            return
        db = self.state.db

        def done(res):
            ok = sum(1 for r in res if r.get("ok"))
            self.notify(f"Enrichment: {ok}/{len(res)} lookups succeeded")
            self.refresh()
        self.main.run_task(Task("TI enrichment", lambda progress=None, cancelled=None: E.enrich(db, cid, plan, st, approved=True, delay=1.0,
                                                                                                progress=progress)), done)


# ------------------------------------------------------------------ search
class SearchWorkspace(Workspace):
    title = "Search"
    subtitle = "Full-text search over findings, extracted tables, notes and evidence metadata"
    topics = ("cases",)

    def __init__(self, state, main):
        super().__init__(state, main)
        from dft.search.engine import SearchEngine
        self.se = SearchEngine(state.db)
        lay = vbox(self)
        bar = QHBoxLayout()
        self.q = QLineEdit()
        self.q.setPlaceholderText('Search... (words, "exact phrase", prefix*, AND/OR/NOT)')
        self.q.returnPressed.connect(self.search)
        self.scope = QComboBox()
        self.scope.addItems(["this case", "all cases"])
        self.kind = QComboBox()
        self.kind.addItems(["(all kinds)", "finding", "table", "event", "ioc", "note", "evidence"])
        b = QPushButton("Search")
        b.setObjectName("Primary")
        b.clicked.connect(self.search)
        ri = QPushButton("Rebuild index")
        ri.clicked.connect(self.reindex)
        for w in (self.q,):
            bar.addWidget(w, 1)
        for w in (self.scope, self.kind, b, ri):
            bar.addWidget(w)
        lay.addLayout(bar)
        sp = QSplitter()
        self.res = DataTable(columns=["kind", "title", "snippet", "evidence_id", "case_id", "ref"])
        self.res.view.doubleClicked.connect(self._open)
        self.hist = QListWidget()
        self.hist.itemDoubleClicked.connect(lambda it: (self.q.setText(it.text().split("  ·  ")[0]), self.search()))
        hw = QWidget()
        hl = QVBoxLayout(hw)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.addWidget(QLabel("<b>Search history</b>"))
        hl.addWidget(self.hist)
        sp.addWidget(self.res)
        sp.addWidget(hw)
        sp.setSizes([1000, 260])
        lay.addWidget(sp, 1)

    def refresh(self):
        self.hist.clear()
        for h in self.se.history(self.state.case_id if self.scope.currentIndex() == 0 else None):
            self.hist.addItem(f"{h['query']}  ·  {h['result_count']} hits")

    def search(self):
        q = self.q.text().strip()
        if not q:
            return
        cid = self.state.case_id if self.scope.currentIndex() == 0 else None
        kinds = [self.kind.currentText()] if self.kind.currentIndex() > 0 else None
        try:
            rows = self.se.search(q, cid, kinds=kinds, limit=2000)
        except Exception as e:
            return error(self, f"Search failed: {e}")
        self.res.set_rows(rows, ["kind", "title", "snippet", "evidence_id", "case_id", "ref"])
        self.refresh()

    def reindex(self):
        cid = self.state.case_id
        if cid:
            self.main.run_task(Task("Rebuild search index", lambda progress=None, cancelled=None: self.se.reindex_case(cid)),
                               lambda *_: self.notify("Search index rebuilt"))

    def _open(self, *_):
        r = self.res.current_row()
        if not r:
            return
        ref = str(r.get("ref") or "")
        if r["case_id"] != self.state.case_id:
            self.state.set_case(r["case_id"])
        kind = str(r["kind"])
        if (kind in ("finding", "event") or kind.startswith("table:")) and ref.split(":")[0].isdigit():
            self.main.open_analysis(int(ref.split(":")[0]))
        elif r["kind"] == "evidence":
            self.main.go("Evidence")
        elif r["kind"] == "note":
            self.main.go("Investigations")


# ------------------------------------------------------------------ reports
class ReportsWorkspace(Workspace):
    title = "Reports"
    subtitle = "Generate HTML, PDF, JSON and CSV reports; verify report integrity"
    topics = ("reports", "cases")

    def __init__(self, state, main):
        super().__init__(state, main)
        lay = vbox(self)
        g = QGroupBox("New report")
        f = QFormLayout(g)
        self.fmt = QComboBox()
        self.fmt.addItems(["html", "pdf", "json", "csv"])
        self.title_ = QLineEdit()
        self.title_.setPlaceholderText("(default: Digital Forensic Examination Report - <case name>)")
        self.sev = QComboBox()
        self.sev.addItems(["info", "low", "medium", "high", "critical"])
        self.book = QCheckBox("Only bookmarked findings")
        self.zone = QLineEdit("UTC")
        self.tl = QSpinBox()
        self.tl.setRange(0, 1_000_000)
        self.tl.setValue(2000)
        self.shots = QListWidget()
        self.shots.setMaximumHeight(70)
        sb = QHBoxLayout()
        add = QPushButton("Add screenshot / image...")
        add.clicked.connect(self._add_shot)
        cap = QPushButton("Capture current window")
        cap.clicked.connect(self._capture)
        clr = QPushButton("Clear")
        clr.clicked.connect(self.shots.clear)
        for w in (add, cap, clr):
            sb.addWidget(w)
        sb.addStretch()
        gen = QPushButton("Generate report")
        gen.setObjectName("Primary")
        gen.clicked.connect(self.generate)
        for lbl, w in (("Format", self.fmt), ("Title", self.title_), ("Minimum severity", self.sev), ("", self.book),
                       ("Display timezone", self.zone), ("Max timeline events", self.tl), ("Screenshots", self.shots)):
            f.addRow(lbl, w)
        f.addRow("", sb)
        f.addRow("", gen)
        lay.addWidget(g)
        bar = QHBoxLayout()
        bar.addWidget(QLabel("<b>Generated reports</b>"))
        bar.addStretch()
        for text, fn in (("Open", self.open), ("Open folder", self.open_folder), ("Verify hash", self.verify)):
            b = QPushButton(text)
            b.clicked.connect(fn)
            bar.addWidget(b)
        lay.addLayout(bar)
        self.table = DataTable(columns=["id", "created_at", "format", "path", "sha256", "generated_by"])
        self.table.view.doubleClicked.connect(self.open)
        lay.addWidget(self.table, 1)

    def refresh(self):
        from dft.reporting.generator import list_reports
        cid = self.state.case_id
        self.table.set_rows(list_reports(self.state.db, cid) if cid else [], ["id", "created_at", "format", "path", "sha256", "generated_by"])

    def _add_shot(self):
        ps, _ = QFileDialog.getOpenFileNames(self, "Add images", "", "Images (*.png *.jpg *.jpeg)")
        for p in ps:
            self.shots.addItem(p)

    def _capture(self):
        from dft.core.cases import case_dir
        from dft.core.timeutil import now_iso
        cid = self.state.case_id
        if not cid:
            return
        pm = self.main.grab()
        p = case_dir(cid) / "work" / f"screenshot_{now_iso().replace(':', '')}.png"
        pm.save(str(p), "PNG")
        self.shots.addItem(str(p))
        self.notify(f"Captured {p.name}")

    def generate(self):
        cid = self.state.case_id
        if not cid:
            return error(self, "Select an investigation first.")
        from dft.reporting.generator import generate
        fmt = self.fmt.currentText()
        kw = dict(min_severity=self.sev.currentText(), bookmarked_only=self.book.isChecked(), display_zone=self.zone.text().strip() or "UTC",
                  timeline_limit=self.tl.value(), screenshots=[self.shots.item(i).text() for i in range(self.shots.count())],
                  title=self.title_.text().strip() or None)
        db = self.state.db

        def done(r):
            self.state.data_changed.emit("reports")
            self.notify(f"Report written: {Path(r['path']).name}")
        self.main.run_task(Task(f"Generate {fmt} report", lambda progress=None, cancelled=None: generate(db, cid, fmt, **kw)), done)

    def open(self, *_):
        r = self.table.current_row()
        if r and Path(r["path"]).exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(r["path"]))

    def open_folder(self):
        r = self.table.current_row()
        if r:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(r["path"]).parent)))

    def verify(self):
        from dft.reporting.generator import verify_report
        r = self.table.current_row()
        if r:
            v = verify_report(self.state.db, r["id"])
            (QMessageBox.information if v["ok"] else QMessageBox.warning)(
                self, "Report integrity", ("Report file matches the recorded SHA-256." if v["ok"] else
                                           f"Report does NOT match the recorded hash.\n{v}"))


# ------------------------------------------------------------------ activity
class ActivityWorkspace(Workspace):
    title = "Activity log"
    subtitle = "Tamper-evident audit log (hash-chained) and background tasks"
    topics = ()

    def __init__(self, state, main):
        super().__init__(state, main)
        lay = vbox(self)
        bar = QHBoxLayout()
        self.scope = QComboBox()
        self.scope.addItems(["this case", "all entries"])
        self.scope.currentIndexChanged.connect(self.refresh)
        v = QPushButton("Verify chains")
        v.clicked.connect(self.verify)
        r = QPushButton("Refresh")
        r.clicked.connect(self.refresh)
        self.status = QLabel()
        bar.addWidget(self.scope)
        bar.addWidget(v)
        bar.addWidget(r)
        bar.addWidget(self.status, 1)
        lay.addLayout(bar)
        t = QTabWidget()
        self.log = DataTable(columns=["id", "timestamp", "actor", "action", "case_id", "evidence_id", "details", "entry_hash"])
        self.tasks = DataTable(columns=["title", "state", "pct", "msg"])
        t.addTab(self.log, "Audit log")
        t.addTab(self.tasks, "Background tasks (this session)")
        lay.addWidget(t, 1)
        state.tasks.changed.connect(self._tasks)

    def refresh(self):
        db = self.state.db
        if self.scope.currentIndex() == 0 and self.state.case_id:
            rows = db.q("SELECT * FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT 50000", (self.state.case_id,))
        else:
            rows = db.q("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50000")
        self.log.set_rows([dict(r) for r in rows], ["id", "timestamp", "actor", "action", "case_id", "evidence_id", "details", "entry_hash"])
        self._tasks()

    def _tasks(self):
        if self.isVisible():
            self.tasks.set_rows([{"title": t.title, "state": t.state, "pct": t.pct, "msg": t.msg} for t in reversed(list(self.state.tasks.tasks.values()))],
                                ["title", "state", "pct", "msg"])

    def verify(self):
        r = self.state.db.integrity_check()
        ok = r["ok"]
        self.status.setText(("<span style='color:#22c55e'>All checks passed</span>" if ok else "<span style='color:#ef4444'>INTEGRITY PROBLEM</span>")
                            + f" · sqlite {r['sqlite']} · audit entries {r['audit_chain']['entries']} · custody entries {r['custody_chain']['entries']}")
        if not ok:
            QMessageBox.warning(self, "Integrity", json.dumps({k: v for k, v in r.items()}, indent=2, default=str)[:4000])
