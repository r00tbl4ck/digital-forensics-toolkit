"""Reusable widgets: data tables with filtering/export, cards, option forms, result viewer, toasts."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from PySide6.QtCore import (QAbstractTableModel, QModelIndex, QRect, QSize, QSortFilterProxyModel, Qt, QTimer, QUrl)
from PySide6.QtGui import QColor, QDesktopServices, QPixmap
from PySide6.QtWidgets import (QLayout, QSizePolicy, QAbstractItemView, QCheckBox, QComboBox, QFileDialog, QFormLayout, QFrame, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMenu, QMessageBox,
                               QPlainTextEdit, QPushButton, QSpinBox, QSplitter, QTableView, QTabWidget, QTextBrowser,
                               QVBoxLayout, QWidget)

from dft.gui.theme import SEVERITY


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _cell(v):
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        return json.dumps(v, default=str)[:2000]
    if isinstance(v, bool):
        return "yes" if v else "no"
    return str(v)


class DictTableModel(QAbstractTableModel):
    def __init__(self, rows: list[dict] | None = None, columns: list[str] | None = None):
        super().__init__()
        self.rows, self.columns = [], []
        self.set_rows(rows or [], columns)

    def set_rows(self, rows: list[dict], columns: list[str] | None = None):
        self.beginResetModel()
        self.rows = list(rows)
        if columns is None:
            seen = {}
            for r in self.rows[:500]:
                for k in r:
                    seen.setdefault(k, None)
            columns = [c for c in seen if not c.startswith("_")]
        self.columns = list(columns)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def data(self, idx, role=Qt.DisplayRole):
        if not idx.isValid():
            return None
        row = self.rows[idx.row()]
        col = self.columns[idx.column()]
        v = row.get(col)
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            s = _cell(v)
            return s if role == Qt.DisplayRole else s[:1500]
        if role == Qt.UserRole:
            if col == "severity" and v in _SEV_RANK:
                return _SEV_RANK[v]
            return v if isinstance(v, (int, float)) and not isinstance(v, bool) else _cell(v).lower()
        if role == Qt.ForegroundRole and col == "severity" and v in SEVERITY:
            return QColor(SEVERITY[v])
        return None

    def headerData(self, section, orient, role=Qt.DisplayRole):
        if role == Qt.DisplayRole:
            return self.columns[section] if orient == Qt.Horizontal else str(section + 1)
        return None

    def row(self, i: int) -> dict:
        return self.rows[i]


class _Proxy(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.setSortRole(Qt.UserRole)
        self.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self.setFilterKeyColumn(-1)

    def lessThan(self, a, b):
        x, y = a.data(Qt.UserRole), b.data(Qt.UserRole)
        try:
            return x < y
        except TypeError:
            return str(x) < str(y)


class DataTable(QWidget):
    """Filterable, sortable table of dicts with CSV/JSON export and copy."""

    def __init__(self, rows=None, columns=None, title: str = "", parent=None):
        super().__init__(parent)
        self.model = DictTableModel(rows or [], columns)
        self.proxy = _Proxy()
        self.proxy.setSourceModel(self.model)
        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.horizontalHeader().setSortIndicator(-1, Qt.AscendingOrder)
        self.proxy.sort(-1)
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.verticalHeader().setDefaultSectionSize(24)
        self.view.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.view.horizontalHeader().setStretchLastSection(True)
        self.view.setWordWrap(False)
        self.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._menu)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter rows...")
        self.filter.setClearButtonEnabled(True)
        self.filter.textChanged.connect(self._filter)
        self.count = QLabel()
        self.count.setObjectName("Muted")
        exp = QPushButton("Export")
        exp.clicked.connect(self.export)
        top = QHBoxLayout()
        if title:
            t = QLabel(f"<b>{title}</b>")
            top.addWidget(t)
        top.addWidget(self.filter, 1)
        top.addWidget(self.count)
        top.addWidget(exp)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(top)
        lay.addWidget(self.view)
        self._update_count()
        self._fit()

    def _filter(self, text):
        self.proxy.setFilterFixedString(text)
        self._update_count()

    def _update_count(self):
        self.count.setText(f"{self.proxy.rowCount():,} / {self.model.rowCount():,} rows")

    def _fit(self):
        h = self.view.horizontalHeader()
        for i, c in enumerate(self.model.columns):
            w = min(380, max(70, len(c) * 9 + 24))
            sample = [len(_cell(r.get(c))) for r in self.model.rows[:50]]
            if sample:
                w = min(380, max(w, max(sample) * 7 + 16))
            h.resizeSection(i, w)

    def set_rows(self, rows, columns=None):
        self.view.horizontalHeader().setSortIndicator(-1, Qt.AscendingOrder)
        self.proxy.sort(-1)
        self.model.set_rows(rows, columns)
        self._update_count()
        self._fit()

    def selected_rows(self) -> list[dict]:
        return [self.model.row(self.proxy.mapToSource(i).row()) for i in self.view.selectionModel().selectedRows()]

    def current_row(self) -> dict | None:
        i = self.view.currentIndex()
        return self.model.row(self.proxy.mapToSource(i).row()) if i.isValid() else None

    def visible_rows(self) -> list[dict]:
        return [self.model.row(self.proxy.mapToSource(self.proxy.index(i, 0)).row()) for i in range(self.proxy.rowCount())]

    def _menu(self, pos):
        m = QMenu(self)
        m.addAction("Copy cell", self._copy_cell)
        m.addAction("Copy row(s) as JSON", lambda: self._copy(json.dumps(self.selected_rows(), indent=2, default=str)))
        m.addAction("Export visible rows...", self.export)
        m.exec(self.view.viewport().mapToGlobal(pos))

    def _copy_cell(self):
        i = self.view.currentIndex()
        if i.isValid():
            self._copy(str(i.data()))

    def _copy(self, text):
        from PySide6.QtWidgets import QApplication
        QApplication.clipboard().setText(text)

    def export(self):
        path, flt = QFileDialog.getSaveFileName(self, "Export table", "table.csv", "CSV (*.csv);;JSON (*.json)")
        if not path:
            return
        rows = self.visible_rows()
        if path.endswith(".json") or "JSON" in flt:
            Path(path).write_text(json.dumps(rows, indent=2, default=str))
        else:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=self.model.columns, extrasaction="ignore")
                w.writeheader()
                for r in rows:
                    w.writerow({k: _cell(r.get(k)) for k in self.model.columns})


class Card(QFrame):
    def __init__(self, label: str, value="-", color: str | None = None):
        super().__init__()
        self.setObjectName("Card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        self.value = QLabel(str(value))
        self.value.setObjectName("CardValue")
        if color:
            self.value.setStyleSheet(f"color: {color}")
        self.label = QLabel(label)
        self.label.setObjectName("CardLabel")
        lay.addWidget(self.value)
        lay.addWidget(self.label)

    def set(self, v):
        self.value.setText(f"{v:,}" if isinstance(v, int) else str(v))


class OptionsForm(QWidget):
    """Builds input widgets from a module's Option declarations."""

    def __init__(self, options=()):
        super().__init__()
        self.form = QFormLayout(self)
        self.form.setContentsMargins(0, 0, 0, 0)
        self.widgets = {}
        self.set_options(options)

    def set_options(self, options):
        while self.form.rowCount():
            self.form.removeRow(0)
        self.widgets = {}
        for o in options:
            if o.type == "bool":
                w = QCheckBox()
                w.setChecked(bool(o.default))
            elif o.type == "int":
                w = QSpinBox()
                w.setRange(-1, 2_000_000_000)
                w.setValue(int(o.default or 0))
            elif o.type == "choice":
                w = QComboBox()
                w.addItems([str(c) for c in o.choices])
                if o.default is not None:
                    w.setCurrentText(str(o.default))
            elif o.type == "path":
                w = PathEdit()
                w.setText(str(o.default or ""))
            elif o.name in ("rule_text",):
                w = QPlainTextEdit()
                w.setFixedHeight(90)
                w.setPlainText(str(o.default or ""))
            else:
                w = QLineEdit(str(o.default if o.default is not None else ""))
            w.setToolTip(o.help)
            lbl = QLabel(o.name.replace("_", " "))
            lbl.setToolTip(o.help)
            self.form.addRow(lbl, w)
            self.widgets[o.name] = (o, w)
        if not options:
            self.form.addRow(QLabel("This module has no options."))

    def values(self) -> dict:
        out = {}
        for name, (o, w) in self.widgets.items():
            if isinstance(w, QCheckBox):
                out[name] = w.isChecked()
            elif isinstance(w, QSpinBox):
                out[name] = w.value()
            elif isinstance(w, QComboBox):
                out[name] = w.currentText()
            elif isinstance(w, QPlainTextEdit):
                out[name] = w.toPlainText()
            else:
                out[name] = w.text()
        return out


class PathEdit(QWidget):
    def __init__(self, directory: bool = False, placeholder: str = ""):
        super().__init__()
        self.directory = directory
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(placeholder or ("Select a folder..." if directory else "Select a file..."))
        b = QPushButton("Browse")
        b.clicked.connect(self._browse)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.edit, 1)
        lay.addWidget(b)
        if not directory:
            bd = QPushButton("Folder")
            bd.setToolTip("Select a folder instead")
            bd.clicked.connect(lambda: self._browse(True))
            lay.addWidget(bd)

    def _browse(self, as_dir=False):
        if self.directory or as_dir:
            p = QFileDialog.getExistingDirectory(self, "Select folder")
        else:
            p, _ = QFileDialog.getOpenFileName(self, "Select file")
        if p:
            self.edit.setText(p)

    def text(self) -> str:
        return self.edit.text().strip()

    def setText(self, t):
        self.edit.setText(t)


class FindingsView(QWidget):
    """Findings grouped by layer, with detail pane."""

    KINDS = [("all", "All"), ("observed", "Observed facts"), ("extracted", "Extracted information"),
             ("interpretation", "Interpretations"), ("conclusion", "Conclusions")]

    def __init__(self, on_bookmark=None):
        super().__init__()
        self.all = []
        self.on_bookmark = on_bookmark
        self.kind = QComboBox()
        for k, t in self.KINDS:
            self.kind.addItem(t, k)
        self.sev = QComboBox()
        self.sev.addItems(["any severity", "low+", "medium+", "high+", "critical"])
        self.kind.currentIndexChanged.connect(self._apply)
        self.sev.currentIndexChanged.connect(self._apply)
        self.table = DataTable(columns=["severity", "kind", "title", "module", "evidence_id", "description"])
        self.table.view.selectionModel().currentRowChanged.connect(self._show)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(False)
        top = QHBoxLayout()
        top.addWidget(QLabel("Layer"))
        top.addWidget(self.kind)
        top.addWidget(QLabel("Severity"))
        top.addWidget(self.sev)
        if on_bookmark:
            b = QPushButton("Toggle bookmark")
            b.setToolTip("Bookmarked findings can be reported on their own")
            b.clicked.connect(self._bookmark)
            top.addWidget(b)
        top.addStretch()
        sp = QSplitter(Qt.Vertical)
        sp.addWidget(self.table)
        sp.addWidget(self.detail)
        sp.setSizes([400, 160])
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addLayout(top)
        lay.addWidget(sp)

    def set_findings(self, rows: list[dict]):
        self.all = rows
        self._apply()

    def _apply(self):
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        k = self.kind.currentData()
        thr = {0: 4, 1: 3, 2: 2, 3: 1, 4: 0}[self.sev.currentIndex()]
        rows = [f for f in self.all if (k == "all" or f.get("kind") == k) and order.get(f.get("severity"), 4) <= thr]
        rows.sort(key=lambda f: (order.get(f.get("severity"), 4), f.get("id") or 0))
        for f in rows:
            if f.get("bookmarked"):
                f["title"] = f["title"] if f["title"].startswith("★ ") else "★ " + f["title"]
        self.table.set_rows(rows, ["severity", "kind", "title", "module", "evidence_id", "description"])

    def _show(self, *_):
        f = self.table.current_row()
        if not f:
            return
        data = f.get("data")
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except Exception:
                pass
        from html import escape
        col = SEVERITY.get(f.get("severity"), "#888")
        html = (f"<h3 style='margin:0'><span style='color:{col}'>[{escape(str(f.get('severity', '')).upper())}]</span> "
                f"{escape(str(f.get('title', '')))}</h3><p><i>{escape(str(f.get('kind', '')))}</i> &middot; module {escape(str(f.get('module', '')))}"
                f" &middot; evidence {escape(str(f.get('evidence_id') or '-'))}</p><p>{escape(str(f.get('description', '')))}</p>")
        if data:
            html += "<pre>" + escape(json.dumps(data, indent=2, default=str)[:20000]) + "</pre>"
        self.detail.setHtml(html)

    def _bookmark(self):
        for f in self.table.selected_rows():
            if f.get("id") and self.on_bookmark:
                self.on_bookmark(f)


class ResultView(QWidget):
    """Displays a ModuleResult: summary, findings, tables, events, IOCs, artifacts, raw JSON."""

    def __init__(self):
        super().__init__()
        self.tabs = QTabWidget()
        self.summary = QTextBrowser()
        self.findings = FindingsView()
        self.tables = QTabWidget()
        self.tables.setDocumentMode(True)
        self.events = DataTable(columns=["ts_utc", "ts_precision", "tz_note", "source", "artifact", "event_type", "description", "ts_original"])
        self.iocs = DataTable(columns=["ioc_type", "value", "context"])
        self.artifacts = QListWidget()
        self.artifacts.itemDoubleClicked.connect(self._open_artifact)
        self.preview = QLabel()
        self.preview.setAlignment(Qt.AlignCenter)
        art = QSplitter()
        self._art = art
        art.addWidget(self.artifacts)
        art.addWidget(self.preview)
        self.artifacts.currentItemChanged.connect(self._preview)
        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        for w, t in ((self.summary, "Summary"), (self.findings, "Findings"), (self.tables, "Data"), (self.events, "Events"),
                     (self.iocs, "IOCs"), (art, "Artifacts"), (self.raw, "Raw JSON")):
            self.tabs.addTab(w, t)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.tabs)

    def show_result(self, r, findings_rows: list[dict] | None = None):
        from html import escape
        d = r.to_dict() if hasattr(r, "to_dict") else r
        col = {"ok": "#22c55e", "partial": "#f59e0b", "error": "#ef4444", "unavailable": "#ef4444", "cancelled": "#8b9bb0"}.get(d["status"], "#888")
        h = [f"<h2 style='margin:0'>{escape(d['module'])} <small>v{escape(str(d['module_version']))}</small></h2>",
             f"<p>Status: <b style='color:{col}'>{escape(d['status'])}</b> &middot; started {escape(str(d['started_at']))} &middot; "
             f"finished {escape(str(d.get('finished_at')))}</p><p>Target: <code>{escape(str(d['target']))}</code></p>"]
        if d.get("summary"):
            h.append("<h3>Summary</h3><table cellpadding=3>" + "".join(
                f"<tr><td><b>{escape(str(k))}</b></td><td>{escape(_cell(v))[:500]}</td></tr>" for k, v in d["summary"].items()) + "</table>")
        if d.get("errors"):
            h.append("<h3 style='color:#ef4444'>Errors</h3><ul>" + "".join(f"<li><pre>{escape(e)[:3000]}</pre></li>" for e in d["errors"]) + "</ul>")
        if d.get("warnings"):
            h.append("<h3 style='color:#f59e0b'>Warnings</h3><ul>" + "".join(f"<li>{escape(w)}</li>" for w in d["warnings"][:200]) + "</ul>")
        if d.get("tool_versions"):
            h.append("<h3>Tools &amp; versions</h3><table cellpadding=3>" + "".join(
                f"<tr><td>{escape(k)}</td><td>{escape(str(v))}</td></tr>" for k, v in d["tool_versions"].items()) + "</table>")
        if d.get("options"):
            h.append(f"<h3>Options</h3><pre>{escape(json.dumps(d['options'], indent=2, default=str))}</pre>")
        self.summary.setHtml("".join(h))
        self.findings.set_findings(findings_rows if findings_rows is not None else
                                   [dict(f, module=d["module"], id=i) for i, f in enumerate(d["findings"])])
        while self.tables.count():
            w = self.tables.widget(0)
            self.tables.removeTab(0)
            w.deleteLater()
        for t in d["tables"]:
            label = f"{t['name']} ({t['total_rows']:,}{'+' if t.get('truncated') else ''})"
            self.tables.addTab(DataTable(t["rows"], t["columns"]), label)
        self.events.set_rows(d["events"])
        self.iocs.set_rows(d["iocs"])
        self.artifacts.clear()
        for a in d.get("artifacts", []):
            it = QListWidgetItem(f"{a.get('description', '')}\n{a.get('path')}")
            it.setData(Qt.UserRole, a.get("path"))
            self.artifacts.addItem(it)
        self.raw.setPlainText(json.dumps({k: v for k, v in d.items() if k != "tables"}, indent=2, default=str)[:2_000_000])
        for w, label in ((self.findings, f"Findings ({len(d['findings'])})"), (self.tables, f"Data ({len(d['tables'])})"),
                         (self.events, f"Events ({len(d['events'])})"), (self.iocs, f"IOCs ({len(d['iocs'])})"),
                         (self._art, f"Artifacts ({len(d.get('artifacts', []))})")):
            self.tabs.setTabText(self.tabs.indexOf(w), label)

    def _preview(self, item, _=None):
        self.preview.clear()
        if not item:
            return
        p = item.data(Qt.UserRole)
        if p and Path(p).suffix.lower() in (".png", ".jpg", ".jpeg", ".gif", ".bmp"):
            pm = QPixmap(p)
            if not pm.isNull():
                self.preview.setPixmap(pm.scaled(480, 480, Qt.KeepAspectRatio, Qt.SmoothTransformation))

    def _open_artifact(self, item):
        p = item.data(Qt.UserRole)
        if p and Path(p).exists():
            target = p if Path(p).is_dir() else str(Path(p).parent)
            QDesktopServices.openUrl(QUrl.fromLocalFile(target))


class Toast(QLabel):
    def __init__(self, parent, text: str, level: str = "info", ms: int = 4500):
        super().__init__(text, parent)
        self.setObjectName("Toast")
        self.setWordWrap(True)
        self.setMaximumWidth(420)
        if level == "error":
            self.setStyleSheet("border-color: #ef4444;")
        self.adjustSize()
        self._place()
        self.show()
        self.raise_()
        QTimer.singleShot(ms, self.deleteLater)

    def _place(self):
        p = self.parentWidget()
        n = len([c for c in p.findChildren(Toast) if c is not self and c.isVisible()])
        self.move(p.width() - self.width() - 24, p.height() - self.height() - 48 - n * (self.height() + 8))


def confirm(parent, title: str, text: str) -> bool:
    return QMessageBox.question(parent, title, text, QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes


def error(parent, text: str, detail: str = ""):
    m = QMessageBox(QMessageBox.Critical, "Error", text, QMessageBox.Ok, parent)
    if detail:
        m.setDetailedText(detail)
    m.exec()


def hbox(*widgets, stretch_last=False, margins=0):
    w = QWidget()
    lay = QHBoxLayout(w)
    lay.setContentsMargins(margins, margins, margins, margins)
    for x in widgets:
        if x is None:
            lay.addStretch()
        else:
            lay.addWidget(x)
    return w


class FlowLayout(QLayout):
    """A row that wraps onto more lines when the window is too narrow.

    ``None`` / int entries are flexible spacers; leftover width on a line is shared between its
    spacers and its horizontally expanding widgets (line edits), so a wide window looks like a
    normal toolbar row and a narrow one wraps instead of forcing a minimum window width."""

    def __init__(self, parent=None, hspacing=8, vspacing=6):
        super().__init__(parent)
        self._items: list = []                  # (QLayoutItem | None, weight)
        self._h, self._v = hspacing, vspacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):
        self._items.append((item, 0))

    def add_spacer(self, weight=1):
        self._items.append((None, max(1, int(weight))))
        self.invalidate()

    def count(self):
        return sum(1 for it, _ in self._items if it is not None)

    def _real(self):
        return [it for it, _ in self._items if it is not None]

    def itemAt(self, i):
        r = self._real()
        return r[i] if 0 <= i < len(r) else None

    def takeAt(self, i):
        r = self._real()
        if not 0 <= i < len(r):
            return None
        it = r[i]
        self._items = [(x, w) for x, w in self._items if x is not it]
        return it

    def expandingDirections(self):
        return Qt.Horizontal

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do(QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do(rect, False)

    def sizeHint(self):
        w = h = 0
        for it, _ in self._items:
            if it is not None and not it.isEmpty():
                s = it.sizeHint()
                w += s.width() + self._h
                h = max(h, s.height())
        m = self.contentsMargins()
        return QSize(w + m.left() + m.right(), h + m.top() + m.bottom())

    def minimumSize(self):
        w = h = 0
        for it, _ in self._items:
            if it is not None and not it.isEmpty():
                s = it.minimumSize().expandedTo(QSize(min(it.sizeHint().width(), 160), 0))
                w, h = max(w, s.width()), max(h, it.sizeHint().height())
        m = self.contentsMargins()
        return QSize(w + m.left() + m.right(), h + m.top() + m.bottom())

    def _do(self, rect, test):
        m = self.contentsMargins()
        r = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        lines, line, x = [], [], 0
        for it, wgt in self._items:
            if it is None:
                line.append((None, wgt, 0))
                continue
            if it.isEmpty():
                continue
            w = min(it.sizeHint().width(), r.width())
            if line and x + w > r.width() and any(e[0] is not None for e in line):
                lines.append(line)
                line, x = [], 0
            line.append((it, 0, w))
            x += w + self._h
        if line:
            lines.append(line)
        y = r.y()
        for ln in lines:
            items = [e for e in ln if e[0] is not None]
            if not items:
                continue
            used = sum(e[2] for e in items) + self._h * (len(items) - 1)
            extra = max(0, r.width() - used)
            grow = [e for e in items if e[0].widget() is not None and
                    e[0].widget().sizePolicy().horizontalPolicy() in (QSizePolicy.Expanding, QSizePolicy.MinimumExpanding)]
            weights = sum(e[1] for e in ln if e[0] is None) + len(grow)
            unit = extra / weights if weights else 0
            lh = max(e[0].sizeHint().height() for e in items)
            x = r.x()
            for it, wgt, w in ln:
                if it is None:
                    x += unit * wgt
                    continue
                if it in [g[0] for g in grow]:
                    w += unit
                if not test:
                    h = it.sizeHint().height()
                    it.setGeometry(QRect(int(x), int(y + (lh - h) / 2), int(w), h))
                x += w + self._h
            y += lh + self._v
        return int(y - self._v - r.y() + m.top() + m.bottom()) if lines else 0


def flowrow(*items) -> FlowLayout:
    """Like a horizontal row; an int / None is a flexible spacer. Wraps when too narrow."""
    lay = FlowLayout()
    for x in items:
        if x is None:
            lay.add_spacer(1)
        elif isinstance(x, int):
            lay.add_spacer(x)
        elif isinstance(x, QLayout):
            holder = QWidget()
            holder.setLayout(x)
            lay.addWidget(holder)
        else:
            lay.addWidget(x)
    return lay


def hline(*items) -> QHBoxLayout:
    """Non-wrapping row (for use inside form layouts, which do not give wrapped rows extra height)."""
    lay = QHBoxLayout()
    lay.setContentsMargins(0, 0, 0, 0)
    for x in items:
        if x is None:
            lay.addStretch()
        elif isinstance(x, int):
            lay.addStretch(x)
        else:
            lay.addWidget(x)
    return lay
