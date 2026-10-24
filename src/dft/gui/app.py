"""DFT desktop workstation (PySide6)."""
from __future__ import annotations

import os
import sys
import traceback

from PySide6.QtCore import Qt, QSize, QTimer
from PySide6.QtGui import QAction, QIcon, QKeySequence
from PySide6.QtWidgets import (QApplication, QComboBox, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
                               QMessageBox, QProgressBar, QPushButton, QStackedWidget, QVBoxLayout, QWidget)

import dft
from dft.gui.theme import palette, stylesheet
from dft.gui.widgets import Toast, error
from dft.gui.workers import Task

NAV = [
    ("INVESTIGATION", ["Dashboard", "Investigations", "Evidence", "Timeline", "IOC manager", "Search", "Reports"]),
    ("ANALYSIS", ["File system", "Disk", "Memory", "Malware", "Network", "Images", "Documents", "Windows", "Linux", "Browser",
                  "Mobile", "Threat intel", "Hex viewer"]),
    ("REVERSE ENGINEERING", ["Disassembler", "Dynamic analysis", "Debugger", "Memory scanner"]),
    ("SYSTEM", ["Batch processing", "Plugin manager", "Settings", "Activity log"]),
]
MODULE_PAGES = {
    "File system": ("file", "Identification, metadata, hidden/deleted indicators, entropy, duplicates, carving, binary compare"),
    "Disk": ("disk", "Raw/split/E01 images, MBR/GPT, file systems, deleted files, unallocated space, slack, carving"),
    "Memory": ("memory", "Volatility 3 analysis of memory images (results are never simulated)"),
    "Malware": ("malware", "Static triage, YARA, reverse engineering and dynamic analysis modules - samples are never uploaded"),
    "Network": ("network", "PCAP/PCAPNG: protocols, conversations, DNS/HTTP/TLS, detections, visualizations"),
    "Images": ("image", "EXIF/GPS, perceptual hashes, comparison, thumbnails, error level analysis"),
    "Documents": ("document", "PDF/Office/ODF/RTF metadata, embedded objects, links, hidden content, revisions"),
    "Windows": ("windows", "EVTX, registry hives, prefetch, LNK, jump lists, recycle bin, tasks, Defender, triage"),
    "Linux": ("linux", "Auth/syslog/journal, accounts, sudo, cron, systemd, shell history, SSH, persistence"),
    "Browser": ("browser", "Chrome/Edge/Firefox history, downloads, cookies, bookmarks, searches, sessions (read-only copies)"),
    "Mobile": ("mobile", "Android backups and logical extractions, iOS backups (no security bypass)"),
    "Threat intel": ("threat_intelligence", "IOC extraction from arbitrary files (offline)"),
}


class MainWindow(QMainWindow):
    def __init__(self, state):
        super().__init__()
        self.state = state
        self.setWindowTitle(f"Digital Forensics Toolkit {dft.__version__}")
        self.resize(1500, 920)
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        # sidebar
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(220)
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(0)
        brand = QLabel("◆ DFT Workstation")
        brand.setObjectName("Brand")
        sl.addWidget(brand)
        self.nav = QListWidget()
        self.nav.setObjectName("Sidebar")
        self.nav.setIconSize(QSize(0, 0))
        for header, items in NAV:
            h = QListWidgetItem(header)
            h.setFlags(Qt.NoItemFlags)
            h.setSizeHint(QSize(200, 30))
            f = h.font()
            f.setPointSizeF(f.pointSizeF() * 0.8)
            f.setBold(True)
            h.setFont(f)
            h.setForeground(Qt.gray)
            self.nav.addItem(h)
            for it in items:
                x = QListWidgetItem(it)
                x.setData(Qt.UserRole, it)
                self.nav.addItem(x)
        self.nav.currentItemChanged.connect(self._nav_changed)
        sl.addWidget(self.nav, 1)
        ver = QLabel(f"  v{dft.__version__} · evidence is opened read-only")
        ver.setObjectName("Muted")
        ver.setStyleSheet("padding: 8px; font-size: 11px;")
        sl.addWidget(ver)
        root.addWidget(side)
        # main area
        main = QWidget()
        ml = QVBoxLayout(main)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(0)
        top = QWidget()
        top.setObjectName("TopBar")
        tl = QHBoxLayout(top)
        tl.setContentsMargins(18, 10, 18, 10)
        tv = QVBoxLayout()
        self.page_title = QLabel()
        self.page_title.setObjectName("PageTitle")
        self.page_sub = QLabel()
        self.page_sub.setObjectName("Muted")
        tv.addWidget(self.page_title)
        tv.addWidget(self.page_sub)
        tl.addLayout(tv, 1)
        tl.addWidget(QLabel("Investigation:"))
        self.case_box = QComboBox()
        self.case_box.setMinimumWidth(380)
        self.case_box.activated.connect(self._case_selected)
        tl.addWidget(self.case_box)
        ml.addWidget(top)
        self.stack = QStackedWidget()
        ml.addWidget(self.stack, 1)
        root.addWidget(main, 1)
        self.setCentralWidget(central)
        # status bar
        self.task_label = QLabel("Ready")
        self.task_bar = QProgressBar()
        self.task_bar.setFixedWidth(240)
        self.task_bar.setVisible(False)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setVisible(False)
        self.cancel_btn.clicked.connect(self._cancel)
        sb = self.statusBar()
        sb.addWidget(self.task_label, 1)
        sb.addPermanentWidget(self.task_bar)
        sb.addPermanentWidget(self.cancel_btn)
        state.tasks.changed.connect(self._tasks_changed)
        state.tasks.notify.connect(lambda lvl, msg: self.toast(msg, lvl))
        state.case_changed.connect(lambda *_: self._load_cases())
        state.data_changed.connect(lambda t: self._load_cases() if t == "cases" else None)
        self.pages = {}
        self._build_pages()
        self._load_cases()
        self._shortcuts()
        self.go("Dashboard")

    # ------------------------------------------------------------- pages
    def _build_pages(self):
        from dft.gui.workspaces.cases import Investigations
        from dft.gui.workspaces.dashboard import Dashboard
        from dft.gui.workspaces.evidence import EvidenceWorkspace
        from dft.gui.workspaces.hexview import HexWorkspace
        from dft.gui.workspaces.investigation import (ActivityWorkspace, IOCWorkspace, ReportsWorkspace, SearchWorkspace,
                                                      TimelineWorkspace)
        from dft.gui.workspaces.modules import MemoryWorkspace, ModuleWorkspace, NetworkWorkspace
        from dft.gui.workspaces.reverse import (DebuggerWorkspace, DisassemblerWorkspace, DynamicWorkspace,
                                                MemoryScannerWorkspace)
        from dft.gui.workspaces.system import BatchWorkspace, PluginsWorkspace, SettingsWorkspace
        fixed = {"Dashboard": Dashboard, "Investigations": Investigations, "Evidence": EvidenceWorkspace, "Timeline": TimelineWorkspace,
                 "IOC manager": IOCWorkspace, "Search": SearchWorkspace, "Reports": ReportsWorkspace, "Hex viewer": HexWorkspace,
                 "Batch processing": BatchWorkspace, "Plugin manager": PluginsWorkspace, "Settings": SettingsWorkspace,
                 "Activity log": ActivityWorkspace, "Disassembler": DisassemblerWorkspace, "Dynamic analysis": DynamicWorkspace,
                 "Debugger": DebuggerWorkspace, "Memory scanner": MemoryScannerWorkspace}
        for _, items in NAV:
            for name in items:
                if name in fixed:
                    w = fixed[name](self.state, self)
                else:
                    cat, sub = MODULE_PAGES[name]
                    cls = NetworkWorkspace if cat == "network" else MemoryWorkspace if cat == "memory" else ModuleWorkspace
                    w = cls(self.state, self, name, cat, sub)
                self.pages[name] = w
                self.stack.addWidget(w)
        self.category_page = {cat: name for name, (cat, _) in MODULE_PAGES.items()}

    def go(self, name: str):
        for i in range(self.nav.count()):
            if self.nav.item(i).data(Qt.UserRole) == name:
                self.nav.setCurrentRow(i)
                return

    def _nav_changed(self, cur, _prev):
        if not cur or not cur.data(Qt.UserRole):
            return
        w = self.pages[cur.data(Qt.UserRole)]
        self.stack.setCurrentWidget(w)
        self.page_title.setText(w.title)
        self.page_sub.setText(w.subtitle)
        try:
            w.activate()
        except Exception as e:
            error(self, f"{w.title}: {e}", traceback.format_exc())

    def open_analysis(self, aid: int):
        row = self.state.db.q1("SELECT module FROM analyses WHERE id=?", (aid,))
        if not row:
            return
        try:
            cat = self.state.registry.get(row["module"]).category
        except KeyError:
            return error(self, f"module {row['module']} is not installed")
        page = self.category_page.get(cat)
        if page:
            self.go(page)
            self.pages[page].show_analysis(aid)

    # ------------------------------------------------------------- cases
    def _load_cases(self):
        from dft.core.cases import CaseManager
        self.case_box.blockSignals(True)
        self.case_box.clear()
        self.case_box.addItem("(no investigation selected)", None)
        for c in CaseManager(self.state.db).list():
            self.case_box.addItem(f"{c['id']} - {c['name']}" + (" [archived]" if c["status"] == "archived" else ""), c["id"])
        i = self.case_box.findData(self.state.case_id)
        self.case_box.setCurrentIndex(max(0, i))
        self.case_box.blockSignals(False)

    def _case_selected(self, i):
        self.state.set_case(self.case_box.itemData(i))

    def create_demo_case(self):
        from dft.core.config import data_home
        from dft.utils.demo_case import build
        db = self.state.db

        def done(cid):
            self.state.data_changed.emit("cases")
            self.state.set_case(cid)
            for t in ("evidence", "analyses", "reports"):
                self.state.data_changed.emit(t)
            self.toast(f"Demo case {cid} created from synthetic data")
        self.run_task(Task("Build demo case", lambda progress=None, cancelled=None: build(db, data_home() / "sample_data", progress=progress)),
                      done)

    # ------------------------------------------------------------- tasks
    def run_task(self, task: Task, on_done=None, quiet=False):
        def err(msg, tb):
            error(self, msg, tb)
        return self.state.tasks.submit(task, on_done, err, quiet=quiet)

    def _tasks_changed(self):
        running = self.state.tasks.running()
        if running:
            t = running[0]
            self.task_label.setText(f"{t.title}: {t.msg}" + (f"  (+{len(running) - 1} more)" if len(running) > 1 else ""))
            self.task_bar.setValue(t.pct)
            self.task_bar.setVisible(True)
            self.cancel_btn.setVisible(True)
        else:
            self.task_label.setText("Ready")
            self.task_bar.setVisible(False)
            self.cancel_btn.setVisible(False)

    def _cancel(self):
        self.state.tasks.cancel_all()

    def toast(self, msg: str, level: str = "info"):
        Toast(self, msg, level)

    def _shortcuts(self):
        for i, name in enumerate(["Dashboard", "Investigations", "Evidence", "Timeline", "IOC manager", "Search", "Reports"], 1):
            a = QAction(self)
            a.setShortcut(QKeySequence(f"Ctrl+{i}"))
            a.triggered.connect(lambda _=False, n=name: self.go(n))
            self.addAction(a)
        f = QAction(self)
        f.setShortcut(QKeySequence("Ctrl+F"))
        f.triggered.connect(lambda: self.go("Search"))
        self.addAction(f)

    def closeEvent(self, e):
        running = self.state.tasks.running()
        if running and QMessageBox.question(self, "Quit", f"{len(running)} task(s) still running. Cancel them and quit?") != QMessageBox.Yes:
            e.ignore()
            return
        self.state.tasks.cancel_all()
        self.state.tasks.wait(10000)
        e.accept()


def main(argv=None) -> int:
    from dft.core.app import setup_logging
    setup_logging()
    QApplication.setApplicationName("Digital Forensics Toolkit")
    QApplication.setOrganizationName("DFT")
    app = QApplication.instance() or QApplication(argv if argv is not None else sys.argv)
    from dft.gui.state import AppState
    state = AppState()
    theme = state.settings().get("theme", "dark")
    app.setStyle("Fusion")
    app.setPalette(palette(theme))
    app.setStyleSheet(stylesheet(theme))
    from dft.core.config import package_data_dir
    icon = package_data_dir() / "logo.svg"
    if icon.exists():
        app.setWindowIcon(QIcon(str(icon)))

    def excepthook(t, v, tb):
        text = "".join(traceback.format_exception(t, v, tb))
        import logging
        logging.getLogger("dft.gui").error(text)
        try:
            error(None, f"Unexpected error: {v}", text)
        except Exception:
            sys.__excepthook__(t, v, tb)
    sys.excepthook = excepthook
    w = MainWindow(state)
    w.show()
    if os.environ.get("DFT_GUI_SMOKE"):
        QTimer.singleShot(int(os.environ["DFT_GUI_SMOKE"]), app.quit)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
