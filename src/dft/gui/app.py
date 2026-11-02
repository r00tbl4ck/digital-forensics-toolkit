"""DFT desktop workstation (PySide6)."""
from __future__ import annotations

import os
import sys
import traceback

from PySide6.QtCore import QMimeData, QPoint, Qt, QSize, QTimer
from PySide6.QtGui import QAction, QColor, QCursor, QDrag, QFont, QIcon, QKeySequence, QPainter, QPixmap
from PySide6.QtWidgets import (QApplication, QComboBox, QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
                               QMenu, QMessageBox, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QStackedWidget, QToolButton,
                               QVBoxLayout, QWidget)

import dft
from dft.gui.icons import icon, pixmap
from dft.gui.theme import colors, configure, is_terminal, palette, stylesheet
from dft.gui.widgets import Toast, error
from dft.gui.workers import Task

NAV = [
    ("INVESTIGATION", ["Dashboard", "Investigations", "Evidence", "Timeline", "IOC manager", "Search", "Reports"]),
    ("ANALYSIS", ["File system", "Disk", "Memory", "Malware", "Network", "Images", "Documents", "Windows", "Linux", "Browser",
                  "Mobile", "Threat intel", "Hex viewer"]),
    ("REVERSE ENGINEERING", ["Disassembler", "Dynamic analysis", "Debugger", "Memory editor"]),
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


PAGE_MIME = "application/x-dft-page"


class NavList(QListWidget):
    """Sidebar list whose entries can be dragged out of the window to open that page in its own window."""

    def __init__(self, main):
        super().__init__()
        self.main = main
        self._press = None
        self.setDragEnabled(True)

    def mousePressEvent(self, e):
        self._press = e.position().toPoint() if e.button() == Qt.LeftButton else None
        super().mousePressEvent(e)

    def mouseMoveEvent(self, e):
        if self._press is None or not (e.buttons() & Qt.LeftButton):
            return super().mouseMoveEvent(e)
        if (e.position().toPoint() - self._press).manhattanLength() < QApplication.startDragDistance() * 2:
            return
        it = self.itemAt(self._press)
        name = it.data(Qt.UserRole) if it else None
        self._press = None
        if not name:
            return
        drag = QDrag(self)
        md = QMimeData()
        md.setData(PAGE_MIME, name.encode())
        md.setText(name)
        drag.setMimeData(md)
        c = self.main.colors
        pm = QPixmap(220, 38)
        pm.fill(Qt.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(QColor(c["panel3"]))
        p.setPen(QColor(c["accent"]))
        p.drawRoundedRect(1, 1, 218, 36, 6, 6)
        p.drawPixmap(10, 9, pixmap(name, c["accent"], 20))
        p.setPen(QColor(c["fg"]))
        p.drawText(38, 0, 180, 38, Qt.AlignVCenter, f"{name}  ⧉")
        p.end()
        drag.setPixmap(pm)
        drag.setHotSpot(QPoint(20, 19))
        result = drag.exec(Qt.MoveAction | Qt.CopyAction)
        # dropped outside every DFT window (desktop, another screen) -> tear the page off there
        # DFT's own windows accept page drops, so "ignored" means it was dropped outside all of them. (On Wayland the
        # cursor position outside our windows is unknown; the compositor then places the new window.)
        if result == Qt.IgnoreAction:
            self.main.detach(name, QCursor.pos())

    def contextMenuEvent(self, e):
        it = self.itemAt(e.pos())
        name = it.data(Qt.UserRole) if it else None
        if not name:
            return
        m = QMenu(self)
        if name in self.main.detached:
            m.addAction("Bring back into the main window", lambda: self.main.dock(name))
            m.addAction("Show its window", lambda: self.main.raise_detached(name))
        else:
            m.addAction(icon("popout", self.main.colors["fg"]), "Open in a new window", lambda: self.main.detach(name))
        m.exec(e.globalPos())


class _PageDropTarget:
    """Mixin: accept a dragged page so dropping it back onto a DFT window does not tear it off."""

    def dragEnterEvent(self, e):
        if e.mimeData().hasFormat(PAGE_MIME):
            e.acceptProposedAction()

    def dragMoveEvent(self, e):
        if e.mimeData().hasFormat(PAGE_MIME):
            e.acceptProposedAction()

    def dropEvent(self, e):
        if e.mimeData().hasFormat(PAGE_MIME):
            e.acceptProposedAction()
            name = bytes(e.mimeData().data(PAGE_MIME)).decode()
            if isinstance(self, MainWindow) and name in self.detached:
                self.dock(name)


class PageWindow(_PageDropTarget, QWidget):
    """A page torn off into its own top-level window (movable to any screen)."""

    def __init__(self, main, name, content):
        super().__init__(None, Qt.Window)
        self.main, self.name, self.content = main, name, content
        self._docking = False
        self.setWindowTitle(f"{name} - DFT")
        self.setAcceptDrops(True)
        self.setAttribute(Qt.WA_DeleteOnClose)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        bar = QWidget()
        bar.setObjectName("TopBar")
        bar.setAttribute(Qt.WA_StyledBackground, True)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(12, 6, 10, 6)
        ic = QLabel()
        ic.setPixmap(pixmap(name, main.colors["accent"], 20))
        bl.addWidget(ic)
        title = QLabel(f"<span style='color:{main.colors['accent']}'>›</span> {main.pages[name].title}" if main.terminal
                       else main.pages[name].title)
        title.setObjectName("PageTitle")
        title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        bl.addWidget(title, 1)
        back = QToolButton()
        back.setObjectName("IconButton")
        back.setIcon(icon("dock", main.colors["fg"]))
        back.setIconSize(QSize(20, 20))
        back.setToolTip("Put this page back into the main window (or just close this window)")
        back.clicked.connect(self.close)
        bl.addWidget(back)
        lay.addWidget(bar)
        line = QWidget()
        line.setObjectName("AccentLine")
        line.setAttribute(Qt.WA_StyledBackground, True)
        line.setFixedHeight(2)
        lay.addWidget(line)
        lay.addWidget(content, 1)
        content.show()

    def take_content(self):
        self.layout().removeWidget(self.content)
        return self.content

    def closeEvent(self, e):
        if not self._docking:
            self._docking = True
            self.main.dock(self.name, from_window=True)
        super().closeEvent(e)


class MainWindow(_PageDropTarget, QMainWindow):
    def __init__(self, state):
        super().__init__()
        self.state = state
        self.setWindowTitle(f"Digital Forensics Toolkit {dft.__version__}")
        self.resize(1500, 920)
        self.setAcceptDrops(True)
        configure(state.settings())
        self.colors = colors()
        self.terminal = is_terminal()
        self._caret = True
        self._user_collapsed = False
        self._auto_collapsed = False
        central = QWidget()
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        # sidebar
        side = QWidget()
        side.setObjectName("SidebarBox")
        side.setAttribute(Qt.WA_StyledBackground, True)
        self.side = side
        sl = QVBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(0)
        self.brand = QLabel()
        self.brand.setObjectName("Brand")
        sl.addWidget(self.brand)
        self.nav = NavList(self)
        self.nav.setObjectName("Sidebar")
        self.nav.setIconSize(QSize(18, 18))
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav.setVerticalScrollMode(QListWidget.ScrollPerPixel)
        self.nav_headers = []
        for header, items in NAV:
            h = QListWidgetItem(header)
            h.setFlags(Qt.NoItemFlags)
            h.setSizeHint(QSize(180, 30))
            f = h.font()
            f.setPointSizeF(f.pointSizeF() * 0.78)
            f.setBold(True)
            f.setLetterSpacing(QFont.AbsoluteSpacing, 1.2)
            h.setFont(f)
            h.setForeground(QColor(self.colors["accent"]))
            self.nav.addItem(h)
            self.nav_headers.append(h)
            for it in items:
                x = QListWidgetItem(icon(it, self.colors["muted"], self.colors["fg"]), it)
                x.setData(Qt.UserRole, it)
                x.setToolTip(it)
                self.nav.addItem(x)
        self.nav.currentItemChanged.connect(self._nav_changed)
        sl.addWidget(self.nav, 1)
        self.side_footer = QLabel(f"v{dft.__version__} · evidence is read-only")
        self.side_footer.setObjectName("SideFooter")
        self.side_footer.setWordWrap(True)
        sl.addWidget(self.side_footer)
        root.addWidget(side)
        # main area
        main = QWidget()
        ml = QVBoxLayout(main)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.setSpacing(0)
        top = QWidget()
        top.setObjectName("TopBar")
        top.setAttribute(Qt.WA_StyledBackground, True)
        tl = QHBoxLayout(top)
        tl.setContentsMargins(10, 8, 16, 8)
        tl.setSpacing(10)
        self.menu_btn = QToolButton()
        self.menu_btn.setObjectName("IconButton")
        self.menu_btn.setIcon(icon("menu", self.colors["fg"]))
        self.menu_btn.setIconSize(QSize(20, 20))
        self.menu_btn.setToolTip("Show / hide the menu labels")
        self.menu_btn.clicked.connect(self._toggle_sidebar)
        tl.addWidget(self.menu_btn, 0, Qt.AlignTop)
        tv = QVBoxLayout()
        tv.setSpacing(1)
        self.page_title = QLabel()
        self.page_title.setObjectName("PageTitle")
        self.page_sub = QLabel()
        self.page_sub.setObjectName("Muted")
        self.page_sub.setWordWrap(True)
        for lab in (self.page_title, self.page_sub):
            lab.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            lab.setMinimumWidth(40)
        tv.addWidget(self.page_title)
        tv.addWidget(self.page_sub)
        tl.addLayout(tv, 1)
        self.pop_btn = QToolButton()
        self.pop_btn.setObjectName("IconButton")
        self.pop_btn.setIcon(icon("popout", self.colors["fg"]))
        self.pop_btn.setIconSize(QSize(20, 20))
        self.pop_btn.setToolTip("Open this page in its own window (Ctrl+Shift+N). "
                                "You can also drag a page from the sidebar out of the window.")
        self.pop_btn.clicked.connect(lambda: self.current_page and self.detach(self.current_page))
        tl.addWidget(self.pop_btn)
        self.case_label = QLabel("Investigation")
        self.case_label.setObjectName("Muted")
        tl.addWidget(self.case_label)
        self.case_box = QComboBox()
        self.case_box.setSizeAdjustPolicy(QComboBox.AdjustToContents)
        self.case_box.setMinimumContentsLength(10)
        self.case_box.setMaximumWidth(420)
        self.case_box.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.case_box.activated.connect(self._case_selected)
        tl.addWidget(self.case_box)
        ml.addWidget(top)
        accent = QWidget()
        accent.setObjectName("AccentLine")
        accent.setAttribute(Qt.WA_StyledBackground, True)
        accent.setFixedHeight(2)
        ml.addWidget(accent)
        self.stack = QStackedWidget()
        self.stack.setMinimumSize(1, 1)
        ml.addWidget(self.stack, 1)
        root.addWidget(main, 1)
        self._set_sidebar(False)
        self._blink_timer = QTimer(self)
        self._blink_timer.timeout.connect(self._blink)
        self._update_blink()
        self.setCentralWidget(central)
        # status bar
        self.task_label = QLabel("Ready")
        self.task_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.task_bar = QProgressBar()
        self.task_bar.setMaximumWidth(240)
        self.task_bar.setMinimumWidth(60)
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
        self.wrappers = {}
        self.detached: dict[str, PageWindow] = {}
        self.placeholders: dict[str, QWidget] = {}
        self.current_page: str | None = None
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
        from dft.gui.workspaces.memedit import MemoryEditorWorkspace
        from dft.gui.workspaces.reverse import DebuggerWorkspace, DisassemblerWorkspace, DynamicWorkspace
        from dft.gui.workspaces.system import BatchWorkspace, PluginsWorkspace, SettingsWorkspace
        fixed = {"Dashboard": Dashboard, "Investigations": Investigations, "Evidence": EvidenceWorkspace, "Timeline": TimelineWorkspace,
                 "IOC manager": IOCWorkspace, "Search": SearchWorkspace, "Reports": ReportsWorkspace, "Hex viewer": HexWorkspace,
                 "Batch processing": BatchWorkspace, "Plugin manager": PluginsWorkspace, "Settings": SettingsWorkspace,
                 "Activity log": ActivityWorkspace, "Disassembler": DisassemblerWorkspace, "Dynamic analysis": DynamicWorkspace,
                 "Debugger": DebuggerWorkspace, "Memory editor": MemoryEditorWorkspace}
        for _, items in NAV:
            for name in items:
                if name in fixed:
                    w = fixed[name](self.state, self)
                else:
                    cat, sub = MODULE_PAGES[name]
                    cls = NetworkWorkspace if cat == "network" else MemoryWorkspace if cat == "memory" else ModuleWorkspace
                    w = cls(self.state, self, name, cat, sub)
                self.pages[name] = w
                sc = QScrollArea()                     # a page smaller than its content scrolls instead of
                sc.setObjectName("PageScroll")          # forcing a minimum size on the whole window
                sc.setWidgetResizable(True)
                sc.setFrameShape(QFrame.NoFrame)
                sc.setWidget(w)
                self.wrappers[name] = sc
                self.stack.addWidget(sc)
        self.category_page = {cat: name for name, (cat, _) in MODULE_PAGES.items()}

    # ------------------------------------------------------------- sidebar
    def _set_sidebar(self, collapsed: bool):
        self.sidebar_collapsed = collapsed
        for h in self.nav_headers:
            h.setHidden(collapsed)
        for i in range(self.nav.count()):
            it = self.nav.item(i)
            name = it.data(Qt.UserRole)
            if name:
                it.setText("" if collapsed else name)
                it.setSizeHint(QSize(40, 36) if collapsed else QSize(180, 32))
        self.side.setFixedWidth(64 if collapsed else 232)
        self._brand_text()
        self.brand.setAlignment(Qt.AlignCenter if collapsed else Qt.AlignLeft | Qt.AlignVCenter)
        self.side_footer.setVisible(not collapsed)

    def _brand_text(self):
        if not self.terminal:
            self.brand.setText("◆" if self.sidebar_collapsed else "◆  DFT WORKSTATION")
            return
        caret = "_" if self._caret else "&nbsp;"
        body = ">" if self.sidebar_collapsed else "&gt; dft-workstation"
        self.brand.setText(f"{body.replace('>', '&gt;')}<span>{caret}</span>")

    def _update_blink(self):
        from dft.gui.theme import prefs
        if self.terminal and prefs().get("ui_cursor_blink", True):
            self._blink_timer.start(600)
        else:
            self._blink_timer.stop()
            self._caret = True
            self._brand_text()

    def apply_appearance(self):
        """Re-read theme / appearance settings and restyle everything without a restart."""
        configure(self.state.settings())
        app = QApplication.instance()
        app.setPalette(palette())
        app.setStyleSheet(stylesheet())
        self.colors = colors()
        self.terminal = is_terminal()
        for i in range(self.nav.count()):
            it = self.nav.item(i)
            name = it.data(Qt.UserRole)
            if name:
                it.setIcon(icon(name, self.colors["muted"], self.colors["fg"]))
            else:
                it.setForeground(QColor(self.colors["accent"]))
        self.menu_btn.setIcon(icon("menu", self.colors["fg"]))
        self.pop_btn.setIcon(icon("popout", self.colors["fg"]))
        self._update_blink()
        self._brand_text()
        cur = self.nav.currentItem()
        if cur is not None:
            self._nav_changed(cur, None)

    def _blink(self):
        self._caret = not self._caret
        self._brand_text()

    def _toggle_sidebar(self):
        self._user_collapsed = not self.sidebar_collapsed
        self._auto_collapsed = False
        self._set_sidebar(self._user_collapsed)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        w = e.size().width()
        if w < 900 and not self.sidebar_collapsed:
            self._auto_collapsed = True
            self._set_sidebar(True)
        elif w >= 1050 and self.sidebar_collapsed and self._auto_collapsed and not self._user_collapsed:
            self._auto_collapsed = False
            self._set_sidebar(False)
        self.case_label.setVisible(w >= 760)
        self.page_sub.setVisible(w >= 640 and e.size().height() >= 420)

    # ------------------------------------------------------------- detachable pages
    def _placeholder(self, name):
        ph = self.placeholders.get(name)
        if ph is None:
            ph = QWidget()
            lay = QVBoxLayout(ph)
            lay.addStretch()
            ic = QLabel()
            ic.setPixmap(pixmap("popout", self.colors["muted"], 48))
            ic.setAlignment(Qt.AlignCenter)
            lay.addWidget(ic)
            t = QLabel(f"{name} is open in its own window.")
            t.setAlignment(Qt.AlignCenter)
            t.setObjectName("PageTitle")
            lay.addWidget(t)
            row = QHBoxLayout()
            row.addStretch()
            show = QPushButton("Show window")
            show.clicked.connect(lambda: self.raise_detached(name))
            back = QPushButton("Bring it back here")
            back.setObjectName("Primary")
            back.clicked.connect(lambda: self.dock(name))
            row.addWidget(show)
            row.addWidget(back)
            row.addStretch()
            lay.addLayout(row)
            lay.addStretch()
            self.placeholders[name] = ph
        return ph

    def detach(self, name: str, pos=None):
        """Move a page into its own window. Only one copy of a page exists, so it is moved, not cloned."""
        if name in self.detached:
            return self.raise_detached(name)
        sc = self.wrappers[name]
        idx = self.stack.indexOf(sc)
        ph = self._placeholder(name)
        self.stack.insertWidget(idx, ph)
        self.stack.removeWidget(sc)
        win = PageWindow(self, name, sc)
        self.detached[name] = win
        size = self.stack.size()
        win.resize(max(640, size.width()), max(480, size.height() + 50))
        if pos is not None:
            win.move(pos - QPoint(40, 20))       # the compositor may ignore this (e.g. Wayland)
        win.show()
        win.raise_()
        win.activateWindow()
        if self.current_page == name:
            self.stack.setCurrentWidget(ph)
        try:
            self.pages[name].activate()
        except Exception:
            pass
        self._mark_nav(name, True)

    def dock(self, name: str, from_window: bool = False):
        win = self.detached.pop(name, None)
        if win is None:
            return
        sc = win.take_content()
        ph = self.placeholders[name]
        idx = self.stack.indexOf(ph)
        self.stack.insertWidget(idx, sc)
        self.stack.removeWidget(ph)
        if self.current_page == name:
            self.stack.setCurrentWidget(sc)
        if not from_window:
            win._docking = True
            win.close()
        self._mark_nav(name, False)

    def raise_detached(self, name: str):
        win = self.detached.get(name)
        if win:
            win.showNormal()
            win.raise_()
            win.activateWindow()

    def _mark_nav(self, name, detached):
        for i in range(self.nav.count()):
            it = self.nav.item(i)
            if it.data(Qt.UserRole) == name:
                f = it.font()
                f.setItalic(detached)
                it.setFont(f)
                it.setToolTip(f"{name} (in its own window)" if detached else name)

    def go(self, name: str):
        for i in range(self.nav.count()):
            if self.nav.item(i).data(Qt.UserRole) == name:
                self.nav.setCurrentRow(i)
                return

    def _nav_changed(self, cur, _prev):
        if not cur or not cur.data(Qt.UserRole):
            return
        name = cur.data(Qt.UserRole)
        w = self.pages[name]
        self.current_page = name
        if name in self.detached:
            self.stack.setCurrentWidget(self.placeholders[name])
            self.raise_detached(name)
        else:
            self.stack.setCurrentWidget(self.wrappers[name])
        self.page_title.setText(f"<span style='color:{self.colors['accent']}'>›</span> {w.title}" if self.terminal else w.title)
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

    def toast(self, msg: str, level: str = "info", where=None):
        target = where if where is not None and where.isWindow() and where is not self else self
        Toast(target, msg, level)

    def _shortcuts(self):
        for i, name in enumerate(["Dashboard", "Investigations", "Evidence", "Timeline", "IOC manager", "Search", "Reports"], 1):
            a = QAction(self)
            a.setShortcut(QKeySequence(f"Ctrl+{i}"))
            a.triggered.connect(lambda _=False, n=name: self.go(n))
            self.addAction(a)
        pop = QAction(self)
        pop.setShortcut(QKeySequence("Ctrl+Shift+N"))
        pop.triggered.connect(lambda: self.current_page and self.detach(self.current_page))
        self.addAction(pop)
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
        for name in list(self.detached):
            self.dock(name)
        e.accept()


def main(argv=None) -> int:
    from dft.core.app import setup_logging
    setup_logging()
    QApplication.setApplicationName("Digital Forensics Toolkit")
    QApplication.setOrganizationName("DFT")
    app = QApplication.instance() or QApplication(argv if argv is not None else sys.argv)
    from dft.gui.state import AppState
    state = AppState()
    configure(state.settings())
    app.setStyle("Fusion")
    app.setPalette(palette())
    app.setStyleSheet(stylesheet())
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
