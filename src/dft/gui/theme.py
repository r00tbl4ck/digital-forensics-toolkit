"""Dark (default) and light themes for the workstation."""
from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

DARK = {"bg": "#0a0e17", "panel": "#0f1522", "panel2": "#161e2e", "panel3": "#1d2739", "line": "#243049", "line2": "#2f3d5c",
        "fg": "#e2e8f0", "muted": "#8392aa", "accent": "#38bdf8", "accent2": "#a78bfa", "grad1": "#0ea5e9", "grad2": "#8b5cf6",
        "sel": "#1f2a4a", "sel_a": "rgba(56, 189, 248, 0.20)", "sel_b": "rgba(139, 92, 246, 0.08)",
        "danger": "#f43f5e", "ok": "#22c55e", "warn": "#f59e0b", "on_accent": "#ffffff"}
LIGHT = {"bg": "#eef2f8", "panel": "#ffffff", "panel2": "#f4f7fc", "panel3": "#e8eef8", "line": "#d6deeb", "line2": "#c3cee0",
         "fg": "#0f172a", "muted": "#5a6a82", "accent": "#4f46e5", "accent2": "#7c3aed", "grad1": "#0284c7", "grad2": "#7c3aed",
         "sel": "#e0e7ff", "sel_a": "rgba(79, 70, 229, 0.16)", "sel_b": "rgba(124, 58, 237, 0.04)",
         "danger": "#e11d48", "ok": "#16a34a", "warn": "#d97706", "on_accent": "#ffffff"}
TERMINAL = {"bg": "#030604", "panel": "#060b07", "panel2": "#0a130d", "panel3": "#0f1d14", "line": "#14301c", "line2": "#1e4a2b",
            "fg": "#c3f2d0", "muted": "#5b8a69", "accent": "#3ddc73", "accent2": "#2ee6c5", "grad1": "#2fca62", "grad2": "#14b393",
            "sel": "#0e2818", "sel_a": "rgba(61, 220, 115, 0.17)", "sel_b": "rgba(46, 230, 197, 0.03)",
            "danger": "#ff5f56", "ok": "#3ddc73", "warn": "#e5c07b", "on_accent": "#02140a"}
THEMES = {"terminal": TERMINAL, "dark": DARK, "light": LIGHT}
MONO = '"JetBrains Mono", "Hack Nerd Font", "Hack", "Fira Code", "Cascadia Code", "Noto Sans Mono", "DejaVu Sans Mono", monospace'
SEVERITY = {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706", "low": "#3b82f6", "info": "#64748b"}


def colors(name: str) -> dict:
    return THEMES.get(name, TERMINAL)


def is_terminal(name: str) -> bool:
    return colors(name) is TERMINAL


def _indicators(c: dict) -> dict:
    """Checkbox / radio images (QSS needs files for custom indicators)."""
    import os
    from pathlib import Path
    d = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "dft" / "theme"
    d.mkdir(parents=True, exist_ok=True)
    g = (f'<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{c['grad1']}"/>'
         f'<stop offset="1" stop-color="{c['grad2']}"/></linearGradient></defs>')
    tick = f'<path d="M4.5 9.2 7.6 12.2 13.5 5.8" fill="none" stroke="{c['on_accent']}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'
    svgs = {
        "cb_off": f'<rect x="1" y="1" width="16" height="16" rx="4.5" fill="{c['panel2']}" stroke="{c['line2']}" stroke-width="1.5"/>',
        "cb_off_hover": f'<rect x="1" y="1" width="16" height="16" rx="4.5" fill="{c['panel3']}" stroke="{c['accent']}" stroke-width="1.5"/>',
        "cb_on": f'{g}<rect x="1" y="1" width="16" height="16" rx="4.5" fill="url(#g)"/>{tick}',
        "cb_dis": f'<rect x="1" y="1" width="16" height="16" rx="4.5" fill="{c['panel']}" stroke="{c['line']}" stroke-width="1.5"/>',
        "cb_on_dis": f'<rect x="1" y="1" width="16" height="16" rx="4.5" fill="{c['line2']}"/>{tick}',
        "cb_part": f'{g}<rect x="1" y="1" width="16" height="16" rx="4.5" fill="url(#g)"/><path d="M5 9h8" stroke="{c['on_accent']}" stroke-width="2.2" stroke-linecap="round"/>',
        "rb_off": f'<circle cx="9" cy="9" r="7.5" fill="{c['panel2']}" stroke="{c['line2']}" stroke-width="1.5"/>',
        "rb_off_hover": f'<circle cx="9" cy="9" r="7.5" fill="{c['panel3']}" stroke="{c['accent']}" stroke-width="1.5"/>',
        "rb_on": f'{g}<circle cx="9" cy="9" r="8" fill="url(#g)"/><circle cx="9" cy="9" r="3.2" fill="{c['on_accent']}"/>',
        "rb_dis": f'<circle cx="9" cy="9" r="7.5" fill="{c['panel']}" stroke="{c['line']}" stroke-width="1.5"/>',
    }
    out = {}
    tag = next(k for k, v in THEMES.items() if v is c)
    for k, body in svgs.items():
        f = d / f"{tag}_{k}.svg"
        txt = f'<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18">{body}</svg>'
        if not f.exists() or f.read_text() != txt:
            f.write_text(txt)
        out[k] = f.as_posix()
    return out


def stylesheet(name: str = "dark") -> str:
    c = colors(name)
    try:
        ind = _indicators(c)
    except OSError:
        ind = None
    grad = f"qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {c['grad1']}, stop:1 {c['grad2']})"
    grad_h = f"qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c['grad1']}, stop:1 {c['grad2']})"
    sel = f"qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c['sel_a']}, stop:1 {c['sel_b']})"
    raised = f"qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {c['panel3']}, stop:1 {c['panel2']})"
    return f"""
    QWidget {{ background: {c['bg']}; color: {c['fg']}; font-size: 13px; }}
    QScrollArea#PageScroll, QScrollArea#PageScroll > QWidget > QWidget {{ background: {c['bg']}; border: none; }}

    /* ---------- sidebar ---------- */
    #SidebarBox {{ background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {c['panel']}, stop:1 {c['bg']});
        border-right: 1px solid {c['line']}; }}
    #SidebarBox QWidget {{ background: transparent; }}
    QListWidget#Sidebar {{ background: transparent; border: none; outline: 0; padding: 4px 0; }}
    QListWidget#Sidebar::item {{ padding: 7px 10px; border-radius: 9px; margin: 1px 8px; color: {c['muted']};
        border-left: 3px solid transparent; }}
    QListWidget#Sidebar::item:selected {{ background: {sel}; color: {c['fg']}; border-left: 3px solid {c['accent']};
        font-weight: 600; }}
    QListWidget#Sidebar::item:hover:!selected {{ background: {c['panel2']}; color: {c['fg']}; }}
    QListWidget#Sidebar::item:disabled {{ background: transparent; border-left: 3px solid transparent; }}
    #SidebarBox QLabel#Brand {{ background: {grad}; color: {c['on_accent']}; font-size: 15px; font-weight: 800; letter-spacing: 1px;
        padding: 14px 14px; border: none; }}
    #BrandSub {{ color: rgba(255,255,255,0.75); background: transparent; font-size: 10px; letter-spacing: 2px; }}
    #SideFooter {{ color: {c['muted']}; font-size: 11px; padding: 8px 12px; background: transparent; }}

    /* ---------- top bar ---------- */
    #TopBar {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c['panel']}, stop:1 {c['panel2']});
        border-bottom: 1px solid {c['line']}; }}
    #TopBar QLabel {{ background: transparent; }}
    #AccentLine {{ background: {grad_h}; border: none; }}
    #PageTitle {{ font-size: 20px; font-weight: 700; }}
    #Muted {{ color: {c['muted']}; }}
    QToolButton#IconButton {{ background: transparent; border: 1px solid transparent; border-radius: 8px; padding: 5px; }}
    QToolButton#IconButton:hover {{ background: {c['panel3']}; border-color: {c['line2']}; }}

    /* ---------- cards ---------- */
    #Card {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {c['panel2']}, stop:1 {c['panel']});
        border: 1px solid {c['line']}; border-top: 2px solid {c['accent']}; border-radius: 12px; }}
    #Card:hover {{ border-color: {c['line2']}; border-top: 2px solid {c['accent2']}; }}
    #CardValue {{ font-size: 28px; font-weight: 800; color: {c['fg']}; background: transparent; }}
    #CardLabel {{ color: {c['muted']}; background: transparent; font-size: 11px; font-weight: 600; letter-spacing: 1px; }}

    QGroupBox {{ border: 1px solid {c['line']}; border-radius: 10px; margin-top: 16px; padding: 12px 10px 10px;
        background: {c['panel']}; }}
    QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 1px 8px; color: {c['accent']}; font-weight: 700;
        background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 6px; }}
    QGroupBox QWidget {{ background: {c['panel']}; }}

    /* ---------- inputs ---------- */
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox, QDateTimeEdit, QDoubleSpinBox, QKeySequenceEdit {{
        background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 8px; padding: 5px 8px;
        selection-background-color: {c['grad2']}; selection-color: {c['on_accent']}; }}
    QLineEdit:hover, QPlainTextEdit:hover, QComboBox:hover, QSpinBox:hover {{ border-color: {c['line2']}; }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
        border: 1px solid {c['accent']}; background: {c['panel3']}; }}
    QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ color: {c['muted']}; background: {c['panel']}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}
    QComboBox QAbstractItemView {{ background: {c['panel2']}; border: 1px solid {c['line2']}; border-radius: 8px; padding: 4px;
        selection-background-color: {c['sel']}; outline: 0; }}

    /* ---------- buttons ---------- */
    QPushButton {{ background: {raised}; border: 1px solid {c['line2']}; border-radius: 8px; padding: 6px 14px; font-weight: 500; }}
    QPushButton:hover {{ border-color: {c['accent']}; color: {c['fg']}; }}
    QPushButton:pressed {{ background: {c['panel2']}; padding-top: 7px; padding-bottom: 5px; }}
    QPushButton:disabled {{ color: {c['muted']}; background: {c['panel']}; border-color: {c['line']}; }}
    QPushButton#Primary {{ background: {grad}; border: 1px solid transparent; color: {c['on_accent']}; font-weight: 700; }}
    QPushButton#Primary:hover {{ border: 1px solid {c['accent']}; }}
    QPushButton#Primary:disabled {{ background: {c['panel3']}; color: {c['muted']}; }}
    QPushButton#Danger {{ background: {c['danger']}; border-color: {c['danger']}; color: white; font-weight: 600; }}

    /* ---------- tables / trees ---------- */
    QTableView, QTreeView, QListView, QTreeWidget, QListWidget, QTableWidget {{ background: {c['panel']};
        alternate-background-color: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 10px;
        gridline-color: {c['line']}; selection-background-color: {c['sel']}; selection-color: {c['fg']}; outline: 0; }}
    QTableView::item:selected, QTreeView::item:selected, QListView::item:selected {{ background: {sel}; color: {c['fg']}; }}
    QTableView::item:hover, QTreeView::item:hover {{ background: {c['panel3']}; }}
    QHeaderView {{ background: transparent; }}
    QHeaderView::section {{ background: {c['panel3']}; color: {c['muted']}; border: none; border-right: 1px solid {c['line']};
        border-bottom: 2px solid {c['line2']}; padding: 6px 8px; font-weight: 700; font-size: 12px; }}
    QHeaderView::section:hover {{ color: {c['fg']}; }}
    QTableCornerButton::section {{ background: {c['panel3']}; border: none; }}

    /* ---------- tabs ---------- */
    QTabWidget::pane {{ border: 1px solid {c['line']}; border-radius: 10px; top: -1px; background: {c['panel']}; }}
    QTabBar::tab {{ background: transparent; padding: 7px 16px; margin-right: 2px; border-top-left-radius: 8px;
        border-top-right-radius: 8px; border-bottom: 2px solid transparent; color: {c['muted']}; font-weight: 600; }}
    QTabBar::tab:hover {{ color: {c['fg']}; background: {c['panel2']}; }}
    QTabBar::tab:selected {{ color: {c['fg']}; background: {c['panel2']}; border-bottom: 2px solid {c['accent']}; }}

    /* ---------- misc ---------- */
    QProgressBar {{ background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 7px; text-align: center;
        height: 14px; color: {c['fg']}; font-size: 11px; }}
    QProgressBar::chunk {{ background: {grad_h}; border-radius: 6px; }}
    QStatusBar {{ background: {c['panel']}; border-top: 1px solid {c['line']}; color: {c['muted']}; }}
    QStatusBar QLabel {{ background: transparent; padding: 2px 8px; }}
    QSplitter::handle {{ background: {c['line']}; }}
    QSplitter::handle:hover {{ background: {c['accent']}; }}
    QSplitter::handle:horizontal {{ width: 3px; }}
    QSplitter::handle:vertical {{ height: 3px; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {c['line2']}; border-radius: 4px; min-height: 28px; }}
    QScrollBar::handle:vertical:hover {{ background: {c['accent']}; }}
    QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
    QScrollBar::handle:horizontal {{ background: {c['line2']}; border-radius: 4px; min-width: 28px; }}
    QScrollBar::handle:horizontal:hover {{ background: {c['accent']}; }}
    QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ width: 0; height: 0; background: none; }}
    QToolTip {{ background: {c['panel3']}; color: {c['fg']}; border: 1px solid {c['accent']}; border-radius: 6px; padding: 5px 8px; }}
    QMenu {{ background: {c['panel2']}; border: 1px solid {c['line2']}; border-radius: 10px; padding: 5px; }}
    QMenu::item {{ padding: 6px 22px 6px 14px; border-radius: 6px; background: transparent; }}
    QMenu::item:selected {{ background: {sel}; color: {c['fg']}; }}
    QMenu::item:disabled {{ color: {c['muted']}; }}
    QMenu::separator {{ height: 1px; background: {c['line']}; margin: 4px 8px; }}
    QDialog {{ background: {c['bg']}; }}
    QCheckBox, QRadioButton {{ spacing: 7px; background: transparent; }}
    QTreeView::indicator, QTableView::indicator, QListView::indicator {{ width: 16px; height: 16px; }}
    """ + ("" if ind is None else f"""
    QCheckBox::indicator, QTreeView::indicator, QTableView::indicator, QListView::indicator,
    QGroupBox::indicator {{ width: 17px; height: 17px; image: url({ind['cb_off']}); }}
    QCheckBox::indicator:hover {{ image: url({ind['cb_off_hover']}); }}
    QCheckBox::indicator:checked, QTreeView::indicator:checked, QTableView::indicator:checked,
    QListView::indicator:checked, QGroupBox::indicator:checked {{ image: url({ind['cb_on']}); }}
    QCheckBox::indicator:indeterminate, QTreeView::indicator:indeterminate {{ image: url({ind['cb_part']}); }}
    QCheckBox::indicator:disabled {{ image: url({ind['cb_dis']}); }}
    QCheckBox::indicator:checked:disabled {{ image: url({ind['cb_on_dis']}); }}
    QRadioButton::indicator {{ width: 17px; height: 17px; image: url({ind['rb_off']}); }}
    QRadioButton::indicator:hover {{ image: url({ind['rb_off_hover']}); }}
    QRadioButton::indicator:checked {{ image: url({ind['rb_on']}); }}
    QRadioButton::indicator:disabled {{ image: url({ind['rb_dis']}); }}
    """) + f"""
    QMessageBox QLabel {{ background: transparent; }}
    #Toast {{ background: {c['panel3']}; border: 1px solid {c['accent']}; border-left: 4px solid {c['accent2']}; border-radius: 10px;
        padding: 10px 16px; font-weight: 600; }}
    """ + (_terminal_extra(c) if c is TERMINAL else "")


def _terminal_extra(c: dict) -> str:
    """Black/green terminal look: monospace chrome, square-ish corners, green glow lines, no colour fills."""
    return f"""
    QWidget {{ font-family: {MONO}; font-size: 12px; }}
    #SidebarBox {{ background: {c['panel']}; border-right: 1px solid {c['line2']}; }}
    #SidebarBox QLabel#Brand {{ background: {c['bg']}; color: {c['accent']}; font-size: 14px; font-weight: 700; letter-spacing: 0px;
        border-bottom: 1px solid {c['line2']}; padding: 14px 14px; }}
    QListWidget#Sidebar::item {{ border-radius: 3px; padding: 6px 10px; }}
    QListWidget#Sidebar::item:selected {{ background: {c['sel']}; color: {c['accent']}; border-left: 3px solid {c['accent']}; }}
    #TopBar {{ background: {c['panel']}; border-bottom: 1px solid {c['line']}; }}
    #PageTitle {{ font-size: 17px; font-weight: 700; color: {c['fg']}; }}
    #Card {{ background: {c['panel']}; border: 1px solid {c['line2']}; border-top: 1px solid {c['accent']}; border-radius: 4px; }}
    #Card:hover {{ border-color: {c['accent']}; }}
    #CardValue {{ color: {c['accent']}; font-size: 26px; }}
    QGroupBox {{ border-radius: 4px; border-color: {c['line2']}; }}
    QGroupBox::title {{ border-radius: 2px; border-color: {c['line2']}; color: {c['accent']}; }}
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox, QDateTimeEdit, QDoubleSpinBox, QKeySequenceEdit {{
        background: {c['bg']}; border-radius: 3px; border-color: {c['line2']}; }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
        background: {c['bg']}; border: 1px solid {c['accent']}; }}
    QPushButton {{ background: {c['panel2']}; border-radius: 3px; border-color: {c['line2']}; color: {c['fg']}; }}
    QPushButton:hover {{ border-color: {c['accent']}; color: {c['accent']}; background: {c['sel']}; }}
    QPushButton#Primary {{ background: {c['accent']}; color: {c['on_accent']}; border: 1px solid {c['accent']}; }}
    QPushButton#Primary:hover {{ background: #5bf08e; border-color: #5bf08e; color: {c['on_accent']}; }}
    QTableView, QTreeView, QListView, QTreeWidget, QListWidget, QTableWidget {{ border-radius: 3px; background: {c['bg']};
        alternate-background-color: {c['panel']}; border-color: {c['line2']}; }}
    QTableView::item:selected, QTreeView::item:selected, QListView::item:selected {{ background: {c['sel']}; color: {c['accent']}; }}
    QHeaderView::section {{ background: {c['panel2']}; color: {c['accent']}; border-bottom: 1px solid {c['accent']}; font-weight: 600; }}
    QTabWidget::pane {{ border-radius: 3px; border-color: {c['line2']}; background: {c['bg']}; }}
    QTabBar::tab {{ border-radius: 0; }}
    QTabBar::tab:selected {{ color: {c['accent']}; background: {c['panel2']}; border-bottom: 2px solid {c['accent']}; }}
    QProgressBar {{ border-radius: 2px; background: {c['bg']}; border-color: {c['line2']}; }}
    QProgressBar::chunk {{ background: {c['accent']}; border-radius: 1px; }}
    QMenu {{ border-radius: 3px; border-color: {c['accent']}; background: {c['panel']}; }}
    QMenu::item {{ border-radius: 2px; }}
    QMenu::item:selected {{ background: {c['sel']}; color: {c['accent']}; }}
    QToolTip {{ border-radius: 2px; background: {c['panel']}; }}
    QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{ border-radius: 2px; }}
    QStatusBar {{ background: {c['panel']}; color: {c['accent']}; border-top: 1px solid {c['line2']}; }}
    #Toast {{ border-radius: 3px; background: {c['panel']}; border: 1px solid {c['accent']}; border-left: 3px solid {c['accent']}; }}
    """


def palette(name: str = "dark") -> QPalette:
    c = colors(name)
    p = QPalette()
    for role, key in ((QPalette.Window, "bg"), (QPalette.Base, "panel"), (QPalette.AlternateBase, "panel2"), (QPalette.Text, "fg"),
                      (QPalette.WindowText, "fg"), (QPalette.Button, "panel2"), (QPalette.ButtonText, "fg"), (QPalette.Highlight, "grad2"),
                      (QPalette.ToolTipBase, "panel3"), (QPalette.ToolTipText, "fg"), (QPalette.PlaceholderText, "muted"),
                      (QPalette.Link, "accent"), (QPalette.Mid, "line"), (QPalette.Midlight, "line2")):
        p.setColor(role, QColor(c[key]))
    p.setColor(QPalette.HighlightedText, QColor(c["on_accent"]))
    for role in (QPalette.Text, QPalette.WindowText, QPalette.ButtonText):
        p.setColor(QPalette.Disabled, role, QColor(c["muted"]))
    return p
