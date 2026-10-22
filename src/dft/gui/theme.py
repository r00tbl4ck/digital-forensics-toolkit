"""Dark (default) and light themes for the workstation."""
from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

DARK = {"bg": "#0f141b", "panel": "#161d27", "panel2": "#1c2532", "line": "#2a3646", "fg": "#d7e0ea", "muted": "#8b9bb0",
        "accent": "#3b82f6", "accent2": "#60a5fa", "sel": "#1e3a5f", "danger": "#ef4444", "ok": "#22c55e", "warn": "#f59e0b"}
LIGHT = {"bg": "#f4f6f9", "panel": "#ffffff", "panel2": "#eef2f7", "line": "#cfd8e3", "fg": "#0f172a", "muted": "#5b6b80",
         "accent": "#2563eb", "accent2": "#1d4ed8", "sel": "#dbeafe", "danger": "#dc2626", "ok": "#16a34a", "warn": "#d97706"}
SEVERITY = {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706", "low": "#3b82f6", "info": "#64748b"}


def colors(name: str) -> dict:
    return LIGHT if name == "light" else DARK


def stylesheet(name: str = "dark") -> str:
    c = colors(name)
    return f"""
    QWidget {{ background: {c['bg']}; color: {c['fg']}; font-size: 13px; }}
    QMainWindow::separator {{ background: {c['line']}; width: 1px; }}
    #Sidebar {{ background: {c['panel']}; border: none; border-right: 1px solid {c['line']}; outline: 0; }}
    #Sidebar::item {{ padding: 7px 14px; border-radius: 6px; margin: 1px 6px; }}
    #Sidebar::item:selected {{ background: {c['sel']}; color: {c['fg']}; }}
    #Sidebar::item:hover:!selected {{ background: {c['panel2']}; }}
    #SidebarHeader {{ color: {c['muted']}; font-size: 11px; font-weight: 600; padding: 12px 18px 4px; background: {c['panel']}; }}
    #Brand {{ background: {c['panel']}; padding: 14px 16px; font-size: 16px; font-weight: 700; color: {c['accent2']}; }}
    #TopBar {{ background: {c['panel']}; border-bottom: 1px solid {c['line']}; }}
    #TopBar QLabel {{ background: transparent; }}
    #PageTitle {{ font-size: 19px; font-weight: 600; }}
    #Muted {{ color: {c['muted']}; }}
    #Card {{ background: {c['panel']}; border: 1px solid {c['line']}; border-radius: 10px; }}
    #CardValue {{ font-size: 26px; font-weight: 700; background: transparent; }}
    #CardLabel {{ color: {c['muted']}; background: transparent; }}
    QGroupBox {{ border: 1px solid {c['line']}; border-radius: 8px; margin-top: 14px; padding: 10px 8px 8px; background: {c['panel']}; }}
    QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; color: {c['muted']}; }}
    QGroupBox QWidget {{ background: {c['panel']}; }}
    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox, QDateTimeEdit, QDoubleSpinBox {{
        background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 6px; padding: 5px 7px; selection-background-color: {c['accent']}; }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {c['accent']}; }}
    QComboBox QAbstractItemView {{ background: {c['panel2']}; selection-background-color: {c['sel']}; }}
    QPushButton {{ background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 6px; padding: 6px 14px; }}
    QPushButton:hover {{ border-color: {c['accent']}; }}
    QPushButton:disabled {{ color: {c['muted']}; }}
    QPushButton#Primary {{ background: {c['accent']}; border-color: {c['accent']}; color: white; font-weight: 600; }}
    QPushButton#Danger {{ background: {c['danger']}; border-color: {c['danger']}; color: white; }}
    QTableView, QTreeView, QListView, QTreeWidget, QListWidget {{ background: {c['panel']}; alternate-background-color: {c['panel2']};
        border: 1px solid {c['line']}; border-radius: 6px; gridline-color: {c['line']}; selection-background-color: {c['sel']};
        selection-color: {c['fg']}; }}
    QHeaderView::section {{ background: {c['panel2']}; color: {c['muted']}; border: none; border-right: 1px solid {c['line']};
        border-bottom: 1px solid {c['line']}; padding: 5px; font-weight: 600; }}
    QTabWidget::pane {{ border: 1px solid {c['line']}; border-radius: 6px; top: -1px; }}
    QTabBar::tab {{ background: transparent; padding: 7px 14px; border-bottom: 2px solid transparent; color: {c['muted']}; }}
    QTabBar::tab:selected {{ color: {c['fg']}; border-bottom-color: {c['accent']}; }}
    QProgressBar {{ background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: 5px; text-align: center; height: 14px; }}
    QProgressBar::chunk {{ background: {c['accent']}; border-radius: 4px; }}
    QStatusBar {{ background: {c['panel']}; border-top: 1px solid {c['line']}; color: {c['muted']}; }}
    QSplitter::handle {{ background: {c['line']}; }}
    QScrollBar:vertical {{ background: transparent; width: 11px; }}
    QScrollBar::handle:vertical {{ background: {c['line']}; border-radius: 5px; min-height: 24px; }}
    QScrollBar:horizontal {{ background: transparent; height: 11px; }}
    QScrollBar::handle:horizontal {{ background: {c['line']}; border-radius: 5px; min-width: 24px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
    QToolTip {{ background: {c['panel2']}; color: {c['fg']}; border: 1px solid {c['line']}; }}
    QMenu {{ background: {c['panel2']}; border: 1px solid {c['line']}; }}
    QMenu::item:selected {{ background: {c['sel']}; }}
    QCheckBox::indicator {{ width: 15px; height: 15px; }}
    #Toast {{ background: {c['panel2']}; border: 1px solid {c['accent']}; border-radius: 8px; padding: 10px 14px; }}
    """


def palette(name: str = "dark") -> QPalette:
    c = colors(name)
    p = QPalette()
    for role, key in ((QPalette.Window, "bg"), (QPalette.Base, "panel"), (QPalette.AlternateBase, "panel2"), (QPalette.Text, "fg"),
                      (QPalette.WindowText, "fg"), (QPalette.Button, "panel2"), (QPalette.ButtonText, "fg"), (QPalette.Highlight, "accent"),
                      (QPalette.ToolTipBase, "panel2"), (QPalette.ToolTipText, "fg"), (QPalette.PlaceholderText, "muted")):
        p.setColor(role, QColor(c[key]))
    p.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    return p
