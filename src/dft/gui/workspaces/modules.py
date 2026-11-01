"""Generic analysis workspace used by every module category, plus category-specific extensions."""
from __future__ import annotations

import math
from html import escape

from PySide6.QtCharts import (QBarCategoryAxis, QBarSeries, QBarSet, QChart, QDateTimeAxis, QLineSeries, QPieSeries,
                              QValueAxis)
from PySide6.QtCore import QDateTime, QPointF, Qt
from PySide6.QtGui import QBrush, QColor, QPainter, QPen
from PySide6.QtWidgets import (QComboBox, QGraphicsScene, QGraphicsView, QGridLayout, QGroupBox, QHBoxLayout, QLabel,
                               QListWidget, QListWidgetItem, QPushButton, QScrollArea, QSplitter, QTextBrowser, QVBoxLayout,
                               QWidget, QCheckBox)

from dft.gui.theme import colors
from dft.gui.widgets import DataTable, OptionsForm, PathEdit, ResultView, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox
from dft.gui.workspaces.dashboard import chart_view, style_axes

ADHOC = "__adhoc__"


class ModuleWorkspace(Workspace):
    category = ""
    topics = ("evidence", "analyses", "plugins", "cases")

    def __init__(self, state, main, title: str, category: str, subtitle: str = "", extra_categories=()):
        super().__init__(state, main)
        self.title, self.category, self.subtitle = title, category, subtitle
        self.categories = (category, *extra_categories)
        lay = vbox(self)
        sp = QSplitter()
        # ---- left: module + target + options
        left = QWidget()
        ll = QVBoxLayout(left)
        self.left_layout = ll
        ll.setContentsMargins(0, 0, 8, 0)
        self.mods = QListWidget()
        self.mods.setMaximumHeight(150)
        self.mods.currentItemChanged.connect(self._module_changed)
        ll.addWidget(QLabel("<b>Module</b>"))
        ll.addWidget(self.mods)
        self.desc = QTextBrowser()
        self.desc.setMaximumHeight(170)
        ll.addWidget(self.desc)
        tg = QGroupBox("Target")
        tl = QVBoxLayout(tg)
        self.evidence = QComboBox()
        self.evidence.currentIndexChanged.connect(self._ev_changed)
        self.sub = PathEdit(placeholder="optional: a file/folder inside the evidence (blank = whole item)")
        self.adhoc_note = QLabel("Ad-hoc mode: results are shown but NOT stored in a case, and no chain of custody is recorded.")
        self.adhoc_note.setWordWrap(True)
        self.adhoc_note.setObjectName("Muted")
        tl.addWidget(self.evidence)
        tl.addWidget(self.sub)
        tl.addWidget(self.adhoc_note)
        ll.addWidget(tg)
        og = QGroupBox("Options")
        ol = QVBoxLayout(og)
        self.opts = OptionsForm()
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setWidget(self.opts)
        sc.setFrameShape(QScrollArea.NoFrame)
        ol.addWidget(sc)
        ll.addWidget(og, 1)
        row = QHBoxLayout()
        self.sandbox = QCheckBox("Sandbox")
        self.sandbox.setToolTip("Run the parser in a resource-limited child process without network access")
        self.sandbox.setChecked(True)
        self.run_btn = QPushButton("Run analysis")
        self.run_btn.setObjectName("Primary")
        self.run_btn.clicked.connect(self.run)
        row.addWidget(self.sandbox)
        row.addStretch()
        row.addWidget(self.run_btn)
        ll.addLayout(row)
        sp.addWidget(left)
        # ---- right: history + results
        right = QSplitter(Qt.Vertical)
        self.history = DataTable(title="Previous analyses", columns=["id", "module", "evidence_id", "status", "finished_at", "summary"])
        self.history.view.selectionModel().currentRowChanged.connect(lambda *_: self._load_selected())
        right.addWidget(self.history)
        self.result = ResultView()
        self.extra_tabs()
        right.addWidget(self.result)
        right.setSizes([170, 600])
        sp.addWidget(right)
        sp.setSizes([360, 1000])
        lay.addWidget(sp, 1)

    def extra_tabs(self):
        pass

    # ----------------------------------------------------------------- state
    def refresh(self):
        reg = self.state.registry
        cur = self.mods.currentItem().data(Qt.UserRole) if self.mods.currentItem() else None
        self.mods.clear()
        for m in sorted(reg.list(), key=lambda m: m.name):
            if m.category in self.categories:
                it = QListWidgetItem(f"{m.title}  ({m.name})" + ("" if m.available() else "  - dependencies missing"))
                it.setData(Qt.UserRole, m.name)
                self.mods.addItem(it)
                if m.name == cur:
                    self.mods.setCurrentItem(it)
        if not self.mods.currentItem() and self.mods.count():
            self.mods.setCurrentRow(0)
        sel = self.evidence.currentData()
        self.evidence.blockSignals(True)
        self.evidence.clear()
        if self.state.case_id:
            from dft.evidence.manager import EvidenceManager
            for e in EvidenceManager(self.state.db).list(self.state.case_id):
                self.evidence.addItem(f"{e['id']} - {e['name']} [{e['evidence_type']}]", e["id"])
        self.evidence.addItem("Ad-hoc file or folder (not stored in a case)", ADHOC)
        i = self.evidence.findData(sel)
        self.evidence.setCurrentIndex(i if i >= 0 else 0)
        self.evidence.blockSignals(False)
        self._ev_changed()
        self.sandbox.setChecked(bool(self.state.settings().get("sandbox_parsers", True)))
        self._load_history()

    def _ev_changed(self, *_):
        adhoc = self.evidence.currentData() == ADHOC
        self.adhoc_note.setVisible(adhoc)
        self.sub.edit.setPlaceholderText("file or folder to analyse" if adhoc else
                                         "optional: a file/folder inside the evidence (blank = whole item)")

    def _module(self):
        it = self.mods.currentItem()
        return self.state.registry.get(it.data(Qt.UserRole)) if it else None

    def _module_changed(self, *_):
        m = self._module()
        if not m:
            return
        deps = "".join(f"<li>{escape(d['name'])}: " + (f"<span style='color:#22c55e'>OK</span> {escape(str(d.get('version', '')))}" if d["ok"]
                       else f"<span style='color:#ef4444'>missing</span> - {escape(d.get('install', ''))}") + "</li>"
                       for d in m.dependency_status())
        self.desc.setHtml(f"<b>{escape(m.title)}</b> <small>v{escape(m.version)}</small><p>{escape(m.description)}</p>"
                          f"<p><small>inputs: {escape(', '.join(m.input_types))}</small></p>" + (f"<ul>{deps}</ul>" if deps else ""))
        self.opts.set_options(m.options)

    def _load_history(self):
        if not self.state.case_id:
            self.history.set_rows([])
            return
        names = [m.name for m in self.state.registry.list() if m.category in self.categories]
        if not names:
            self.history.set_rows([])
            return
        rows = [dict(r) for r in self.state.db.q(
            f"SELECT id, module, evidence_id, status, finished_at, summary FROM analyses WHERE case_id=? AND module IN "
            f"({','.join('?' * len(names))}) ORDER BY id DESC", (self.state.case_id, *names))]
        self.history.set_rows(rows, ["id", "module", "evidence_id", "status", "finished_at", "summary"])

    def _load_selected(self):
        r = self.history.current_row()
        if r:
            self.show_analysis(r["id"])

    def show_analysis(self, aid: int):
        from dft.analysis.service import load_result
        try:
            res = load_result(self.state.db, aid)
        except Exception as e:
            return error(self, str(e))
        if res is None:
            row = self.state.db.q1("SELECT status, error FROM analyses WHERE id=?", (aid,))
            self.result.summary.setHtml(f"<h3>Analysis #{aid}: {escape(row['status'])}</h3><pre>{escape(row['error'] or '')}</pre>")
            self.result.tabs.setCurrentIndex(0)
            return
        frows = [dict(f) for f in self.state.db.q("SELECT * FROM findings WHERE analysis_id=?", (aid,))]
        ev = self.state.db.q1("SELECT evidence_id, module FROM analyses WHERE id=?", (aid,))
        if ev:
            i = self.evidence.findData(ev["evidence_id"])
            if i >= 0:
                self.evidence.setCurrentIndex(i)
            for j in range(self.mods.count()):
                if self.mods.item(j).data(Qt.UserRole) == ev["module"]:
                    self.mods.setCurrentRow(j)
        self.result.show_result(res, frows)
        self.after_result(res)

    def after_result(self, res):
        pass

    # ------------------------------------------------------------------- run
    def run(self):
        m = self._module()
        if not m:
            return
        if not m.available():
            missing = [d for d in m.dependency_status() if not d["ok"] and d["required"]]
            return error(self, f"{m.name} cannot run: missing " + ", ".join(f"{d['name']} ({d.get('install', '')})" for d in missing))
        opts = self.opts.values()
        ev = self.evidence.currentData()
        sub = self.sub.text() or None
        sandbox = self.sandbox.isChecked()
        if ev == ADHOC or ev is None:
            if not sub:
                return error(self, "Choose a file or folder to analyse.")
            from dft.plugins.base import AnalysisContext
            import tempfile

            def work(progress=None, cancelled=None):
                wd = tempfile.mkdtemp(prefix="dft-adhoc-")
                return m.execute(AnalysisContext(sub, opts, wd, {}, progress, cancelled, self.state.settings()))

            def done(res):
                self.result.show_result(res)
                self.after_result(res)
            self.main.run_task(Task(f"{m.name} (ad-hoc)", work), done)
            return
        from dft.analysis.service import AnalysisService
        cid = self.state.case_id

        def work2(progress=None, cancelled=None):
            return AnalysisService(self.state.db, self.state.registry).run(cid, m.name, ev, sub, opts, progress, cancelled, sandbox)

        def done2(out):
            aid, res = out
            self.state.data_changed.emit("analyses")
            self._load_history()
            self.show_analysis(aid)
            self.notify(f"{m.name}: {res.status}, {len(res.findings)} findings", "info" if res.status in ("ok", "partial") else "error")
        self.main.run_task(Task(f"{m.name} on {ev}", work2), done2)


# ---------------------------------------------------------------- network
class NetworkWorkspace(ModuleWorkspace):
    def extra_tabs(self):
        self.viz = QWidget()
        self.viz_lay = QGridLayout(self.viz)
        self.result.tabs.insertTab(1, self.viz, "Visualizations")

    def after_result(self, res):
        while self.viz_lay.count():
            w = self.viz_lay.takeAt(0).widget()
            if w:
                w.deleteLater()
        theme = self.state.settings().get("theme", "terminal")
        pd = res.table("protocol_distribution")
        if pd and pd.rows:
            from dft.reporting.charts import PALETTE
            pie = QPieSeries()
            for i, r in enumerate(pd.rows[:8]):
                sl = pie.append(f"{r['protocol']} ({r['packets']})", r["packets"])
                sl.setColor(QColor(PALETTE[i % len(PALETTE)]))
            ch = QChart()
            ch.addSeries(pie)
            ch.setTitle("Protocol distribution")
            ch.legend().setAlignment(Qt.AlignRight)
            self.viz_lay.addWidget(chart_view(ch, theme), 0, 0)
        tt = res.table("top_talkers")
        if tt and tt.rows:
            rows = tt.rows[:10]
            s1, s2 = QBarSet("sent"), QBarSet("received")
            for r in rows:
                s1.append(r["bytes_sent"])
                s2.append(r["bytes_received"])
            ser = QBarSeries()
            ser.append(s1)
            ser.append(s2)
            ch = QChart()
            ch.addSeries(ser)
            ch.setTitle("Top talkers (bytes)")
            ax = QBarCategoryAxis()
            ax.append([r["ip"] for r in rows])
            ax.setLabelsAngle(-45)
            ch.addAxis(ax, Qt.AlignBottom)
            ser.attachAxis(ax)
            ay = QValueAxis()
            ay.setLabelFormat("%.0f")
            ch.addAxis(ay, Qt.AlignLeft)
            ser.attachAxis(ay)
            style_axes(ch, theme)
            self.viz_lay.addWidget(chart_view(ch, theme), 0, 1)
        tpm = res.table("traffic_per_minute")
        if tpm and len(tpm.rows) > 0:
            ls = QLineSeries()
            for r in tpm.rows:
                dt = QDateTime.fromString(r["minute"].replace("Z", ""), Qt.ISODate)
                dt.setTimeZone(QDateTime.currentDateTimeUtc().timeZone())
                ls.append(dt.toMSecsSinceEpoch(), r["bytes"])
            ch = QChart()
            ch.addSeries(ls)
            ch.setTitle("Traffic over time (bytes per minute, UTC)")
            ax = QDateTimeAxis()
            ax.setFormat("MM-dd HH:mm")
            ch.addAxis(ax, Qt.AlignBottom)
            ls.attachAxis(ax)
            ay = QValueAxis()
            ay.setLabelFormat("%.0f")
            ch.addAxis(ay, Qt.AlignLeft)
            ls.attachAxis(ay)
            ch.legend().hide()
            style_axes(ch, theme)
            self.viz_lay.addWidget(chart_view(ch, theme), 1, 0)
        conv = res.table("conversations")
        if conv and conv.rows:
            self.viz_lay.addWidget(ConversationGraph(conv.rows, theme), 1, 1)


class ConversationGraph(QGraphicsView):
    """Host-to-host communication graph (circular layout, edge width ~ log bytes)."""

    def __init__(self, convs: list[dict], theme: str, max_nodes: int = 30):
        super().__init__()
        c = colors(theme)
        self.setRenderHint(QPainter.Antialiasing)
        self.setMinimumHeight(260)
        sc = QGraphicsScene()
        sc.setBackgroundBrush(QColor(c["panel"]))
        self.setScene(sc)
        weight = {}
        for x in convs:
            a, b = x.get("src") or x.get("a"), x.get("dst") or x.get("b")
            if not a or not b:
                continue
            k = tuple(sorted((a, b)))
            weight[k] = weight.get(k, 0) + (x.get("bytes_out", 0) or 0) + (x.get("bytes_in", 0) or 0)
        deg = {}
        for (a, b), w in weight.items():
            deg[a] = deg.get(a, 0) + w
            deg[b] = deg.get(b, 0) + w
        nodes = [n for n, _ in sorted(deg.items(), key=lambda x: -x[1])[:max_nodes]]
        if not nodes:
            return
        R = 110 + 6 * len(nodes)
        pos = {n: QPointF(R * math.cos(2 * math.pi * i / len(nodes)), R * math.sin(2 * math.pi * i / len(nodes))) for i, n in enumerate(nodes)}
        mx = max(weight.values()) or 1
        from dft.modules.threat_intelligence.ioc import classify_ip
        for (a, b), w in weight.items():
            if a in pos and b in pos:
                pen = QPen(QColor(c["accent2"]))
                pen.setWidthF(0.5 + 4 * math.log1p(w) / math.log1p(mx))
                sc.addLine(pos[a].x(), pos[a].y(), pos[b].x(), pos[b].y(), pen)
        for n in nodes:
            scope = classify_ip(n)
            col = {"public": "#ef4444", "documentation": "#f59e0b", "private": "#22c55e"}.get(scope, "#94a3b8")
            r = 7 + 8 * math.log1p(deg[n]) / math.log1p(max(deg.values()))
            el = sc.addEllipse(pos[n].x() - r, pos[n].y() - r, 2 * r, 2 * r, QPen(Qt.NoPen), QBrush(QColor(col)))
            el.setToolTip(f"{n} ({scope}) - {deg[n]:,} bytes")
            t = sc.addText(n)
            t.setDefaultTextColor(QColor(c["fg"]))
            t.setPos(pos[n].x() + r, pos[n].y() - 10)
        lg = sc.addText("green: private  amber: documentation/test range  red: public")
        lg.setDefaultTextColor(QColor(c["muted"]))
        lg.setPos(-R, R + 30)
        self.fitInView(sc.itemsBoundingRect(), Qt.KeepAspectRatio)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if self.scene():
            self.fitInView(self.scene().itemsBoundingRect(), Qt.KeepAspectRatio)


# ---------------------------------------------------------------- memory
class MemoryWorkspace(ModuleWorkspace):
    def extra_tabs(self):
        self.plugins_btn = QPushButton("List installed Volatility plugins")
        self.plugins_btn.clicked.connect(self._list_plugins)
        self.left_layout.insertWidget(4, self.plugins_btn)

    def _list_plugins(self):
        from dft.modules.memory_forensics.volatility import PLUGIN_SETS, available_plugins, vol_version

        def done(names):
            rows = [{"plugin": n, "os": n.split(".")[0], "in_default_set": any(n in v for v in PLUGIN_SETS.values())} for n in names]
            dt = DataTable(rows, ["plugin", "os", "in_default_set"])
            self.result.tables.addTab(dt, f"Volatility {vol_version() or '?'} plugins ({len(rows)})")
            self.result.tabs.setCurrentIndex(self.result.tabs.indexOf(self.result.tables))
            self.result.tables.setCurrentWidget(dt)
            if not names:
                self.notify("Volatility 3 is not installed or exposes no plugins", "error")
        self.main.run_task(Task("List Volatility plugins", lambda progress=None, cancelled=None: available_plugins()), done)
