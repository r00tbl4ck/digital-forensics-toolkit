from __future__ import annotations

from PySide6.QtCharts import QBarCategoryAxis, QBarSeries, QBarSet, QChart, QChartView, QPieSeries, QValueAxis
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QPushButton, QSplitter, QVBoxLayout, QWidget

from dft.gui.theme import SEVERITY, colors
from dft.gui.widgets import Card, DataTable
from dft.gui.workspaces.base import Workspace, vbox


def chart_view(chart: QChart, theme: str) -> QChartView:
    c = colors(theme)
    chart.setBackgroundBrush(QColor(c["panel"]))
    chart.setTitleBrush(QColor(c["fg"]))
    chart.legend().setLabelColor(QColor(c["fg"]))
    chart.setMargins(chart.margins().__class__(4, 4, 4, 4))
    v = QChartView(chart)
    v.setRenderHint(QPainter.Antialiasing)
    v.setMinimumHeight(230)
    return v


def style_axes(chart, theme):
    c = colors(theme)
    for ax in chart.axes():
        ax.setLabelsColor(QColor(c["fg"]))
        ax.setGridLineColor(QColor(c["line"]))


class Dashboard(Workspace):
    title = "Dashboard"
    subtitle = "Overview of the active investigation and the workstation"
    topics = ("cases", "evidence", "analyses", "reports", "iocs")

    def __init__(self, state, main):
        super().__init__(state, main)
        lay = vbox(self)
        self.header = QLabel()
        self.header.setObjectName("PageTitle")
        self.sub = QLabel()
        self.sub.setObjectName("Muted")
        self.sub.setWordWrap(True)
        lay.addWidget(self.header)
        lay.addWidget(self.sub)
        grid = QGridLayout()
        self.cards = {}
        for i, (k, label) in enumerate([("evidence", "Evidence items"), ("analyses", "Analyses"), ("findings", "Findings"),
                                        ("high_findings", "High / critical"), ("events", "Timeline events"), ("iocs", "Indicators")]):
            c = Card(label, "-", SEVERITY["high"] if k == "high_findings" else None)
            self.cards[k] = c
            grid.addWidget(c, 0, i)
        lay.addLayout(grid)
        self.charts = QHBoxLayout()
        lay.addLayout(self.charts)
        sp = QSplitter()
        self.top = DataTable(title="Highest-severity findings", columns=["severity", "title", "module", "evidence_id"])
        self.recent = DataTable(title="Recent activity", columns=["timestamp", "actor", "action"])
        sp.addWidget(self.top)
        sp.addWidget(self.recent)
        lay.addWidget(sp, 1)
        btns = QHBoxLayout()
        for text, page in (("New investigation", "Investigations"), ("Add evidence", "Evidence"), ("Timeline", "Timeline"),
                           ("Generate report", "Reports")):
            b = QPushButton(text)
            b.clicked.connect(lambda _=False, p=page: self.main.go(p))
            btns.addWidget(b)
        self.demo = QPushButton("Create demo case (synthetic data)")
        self.demo.setToolTip("Generates fabricated sample evidence and runs a full analysis - useful for exploring DFT")
        self.demo.clicked.connect(self.main.create_demo_case)
        btns.addWidget(self.demo)
        btns.addStretch()
        lay.addLayout(btns)

    def refresh(self):
        from dft.core.cases import CaseManager
        while self.charts.count():
            w = self.charts.takeAt(0).widget()
            if w:
                w.deleteLater()
        theme = self.state.settings().get("theme", "terminal")
        case = self.state.case()
        db = self.state.db
        if not case:
            n = db.q1("SELECT COUNT(*) FROM cases")[0]
            self.header.setText("Digital Forensics Toolkit")
            self.sub.setText(f"{n} investigation(s) in the database. Select one with the case selector, create a new investigation, "
                             "or build the synthetic demo case to explore every workspace.")
            for c in self.cards.values():
                c.set("-")
            self.top.set_rows([])
            self.recent.set_rows([dict(r) for r in db.q("SELECT timestamp, actor, action FROM audit_log ORDER BY id DESC LIMIT 200")])
            return
        st = CaseManager(db).stats(case["id"])
        self.header.setText(f"{case['name']}")
        self.sub.setText(f"{case['id']} · status {case['status']} · priority {case['priority']} · investigator {case['investigator'] or '-'}"
                         f"\n{case['description'][:400]}")
        for k, c in self.cards.items():
            c.set(st.get(k, 0))
        # severity chart
        sev = {r[0]: r[1] for r in db.q("SELECT severity, COUNT(*) FROM findings WHERE case_id=? GROUP BY severity", (case["id"],))}
        pie = QPieSeries()
        for k in ("critical", "high", "medium", "low", "info"):
            if sev.get(k):
                s = pie.append(f"{k} ({sev[k]})", sev[k])
                s.setColor(QColor(SEVERITY[k]))
        pie.setHoleSize(0.45)
        ch = QChart()
        ch.addSeries(pie)
        ch.setTitle("Findings by severity")
        ch.legend().setAlignment(Qt.AlignRight)
        self.charts.addWidget(chart_view(ch, theme))
        # findings per module
        mods = db.q("SELECT module, COUNT(*) FROM findings WHERE case_id=? GROUP BY module ORDER BY 2 DESC LIMIT 8", (case["id"],))
        if mods:
            bs = QBarSet("findings")
            bs.setColor(QColor(colors(theme)["accent"]))
            for m in mods:
                bs.append(m[1])
            ser = QBarSeries()
            ser.append(bs)
            ch2 = QChart()
            ch2.addSeries(ser)
            ch2.setTitle("Findings by module")
            ax = QBarCategoryAxis()
            ax.append([m[0] for m in mods])
            ch2.addAxis(ax, Qt.AlignBottom)
            ser.attachAxis(ax)
            ay = QValueAxis()
            ay.setLabelFormat("%d")
            ch2.addAxis(ay, Qt.AlignLeft)
            ser.attachAxis(ay)
            ch2.legend().hide()
            style_axes(ch2, theme)
            self.charts.addWidget(chart_view(ch2, theme))
        rows = [dict(r) for r in db.q("""SELECT severity, title, module, evidence_id FROM findings WHERE case_id=?
               ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id LIMIT 200""",
                                      (case["id"],))]
        self.top.set_rows(rows, ["severity", "title", "module", "evidence_id"])
        self.recent.set_rows([dict(r) for r in db.q("SELECT timestamp, actor, action FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT 200",
                                                    (case["id"],))], ["timestamp", "actor", "action"])
