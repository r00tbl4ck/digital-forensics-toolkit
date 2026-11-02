"""Themes and appearance preferences for the workstation.

A theme gives the base colours; appearance preferences (accent colour, text size, density, font,
corner style) are layered on top and can be changed live from Settings -> Appearance.
"""
from __future__ import annotations

from PySide6.QtGui import QColor, QPalette

# Terminal: neutral graphite surfaces; the accent is used only for small highlights.
TERMINAL = {"bg": "#0b0c0d", "panel": "#101214", "panel2": "#15181a", "panel3": "#1b1f22", "line": "#23282c", "line2": "#2f353a",
            "fg": "#d6dade", "muted": "#7d858c", "accent": "#4ade80", "accent2": "#34d399", "grad1": "#4ade80", "grad2": "#34d399",
            "sel": "#1a2a20", "danger": "#f87171", "ok": "#4ade80", "warn": "#fbbf24"}
DARK = {"bg": "#0a0e17", "panel": "#0f1522", "panel2": "#161e2e", "panel3": "#1d2739", "line": "#243049", "line2": "#2f3d5c",
        "fg": "#e2e8f0", "muted": "#8392aa", "accent": "#38bdf8", "accent2": "#a78bfa", "grad1": "#0ea5e9", "grad2": "#8b5cf6",
        "sel": "#1f2a4a", "danger": "#f43f5e", "ok": "#22c55e", "warn": "#f59e0b"}
LIGHT = {"bg": "#eef2f8", "panel": "#ffffff", "panel2": "#f4f7fc", "panel3": "#e8eef8", "line": "#d6deeb", "line2": "#c3cee0",
         "fg": "#0f172a", "muted": "#5a6a82", "accent": "#4f46e5", "accent2": "#7c3aed", "grad1": "#0284c7", "grad2": "#7c3aed",
         "sel": "#e0e7ff", "danger": "#e11d48", "ok": "#16a34a", "warn": "#d97706"}
THEMES = {"terminal": TERMINAL, "dark": DARK, "light": LIGHT}

# accent presets: (main, secondary)
ACCENTS = {"theme default": None, "green": ("#4ade80", "#34d399"), "cyan": ("#22d3ee", "#38bdf8"), "blue": ("#60a5fa", "#818cf8"),
           "violet": ("#a78bfa", "#c084fc"), "pink": ("#f472b6", "#fb7185"), "red": ("#f87171", "#fb923c"),
           "amber": ("#fbbf24", "#f59e0b"), "white": ("#e5e7eb", "#cbd5e1")}
ACCENTS_LIGHT = {"green": ("#16a34a", "#059669"), "cyan": ("#0891b2", "#0284c7"), "blue": ("#2563eb", "#4f46e5"),
                 "violet": ("#7c3aed", "#9333ea"), "pink": ("#db2777", "#e11d48"), "red": ("#dc2626", "#ea580c"),
                 "amber": ("#d97706", "#b45309"), "white": ("#334155", "#475569")}
SIZES = {"small": 11.5, "normal": 13.0, "large": 15.0, "extra large": 17.0}
DENSITIES = {"compact": 0.6, "comfortable": 1.0, "spacious": 1.4}
FONTS = ("monospace everywhere", "monospace for data only", "system font")
CORNERS = {"sharp": 0.3, "rounded": 1.0, "round": 1.6}
DEFAULT_PREFS = {"theme": "terminal", "ui_accent": "theme default", "ui_size": "normal", "ui_density": "comfortable",
                 "ui_font": "theme default", "ui_corners": "theme default", "ui_cursor_blink": True}
MONO = '"JetBrains Mono", "Hack Nerd Font", "Hack", "Fira Code", "Cascadia Code", "Noto Sans Mono", "DejaVu Sans Mono", monospace'
SEVERITY = {"critical": "#dc2626", "high": "#ea580c", "medium": "#d97706", "low": "#3b82f6", "info": "#64748b"}

_prefs: dict = dict(DEFAULT_PREFS)


def configure(settings: dict) -> dict:
    """Take appearance preferences from the settings dict (unknown values fall back to defaults)."""
    for k, v in DEFAULT_PREFS.items():
        val = settings.get(k, v)
        _prefs[k] = v if val is None else val
    return dict(_prefs)


def prefs() -> dict:
    return dict(_prefs)


def _rgba(hex_color: str, a: float) -> str:
    c = QColor(hex_color)
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {a})"


def _mix(a: str, b: str, t: float) -> str:
    ca, cb = QColor(a), QColor(b)
    return QColor(round(ca.red() + (cb.red() - ca.red()) * t), round(ca.green() + (cb.green() - ca.green()) * t),
                  round(ca.blue() + (cb.blue() - ca.blue()) * t)).name()


def theme_name(name: str | None = None) -> str:
    return name if name in THEMES else (_prefs.get("theme") if _prefs.get("theme") in THEMES else "terminal")


def colors(name: str | None = None) -> dict:
    """Colours of a theme with the user's accent applied. Unknown / missing name = the configured theme."""
    name = theme_name(name)
    base = THEMES[name]
    c = dict(base)
    acc = ACCENTS.get(_prefs.get("ui_accent") or "theme default")
    if acc:
        if base is LIGHT:
            acc = ACCENTS_LIGHT.get(_prefs["ui_accent"], acc)
        c["accent"], c["accent2"] = acc
        c["grad1"], c["grad2"] = acc
        c["sel"] = _mix(c["panel"], acc[0], 0.16 if base is not LIGHT else 0.12)
    c["sel_a"] = _rgba(c["accent"], 0.16 if base is not LIGHT else 0.14)
    c["sel_b"] = _rgba(c["accent2"], 0.03)
    c["on_accent"] = "#0b0c0d" if QColor(c["accent"]).lightnessF() > 0.62 else "#ffffff"
    c["name"] = name
    return c


def is_terminal(name: str | None = None) -> bool:
    return theme_name(name) == "terminal"


def _choice(key: str, table, default: str) -> str:
    v = _prefs.get(key) or "theme default"
    return default if v == "theme default" or v not in table else v


def _indicators(c: dict, rf: float) -> dict:
    """Checkbox / radio images (QSS needs files for custom indicators)."""
    import hashlib
    import os
    from pathlib import Path
    d = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "dft" / "theme"
    d.mkdir(parents=True, exist_ok=True)
    r = min(8.0, 4.5 * rf)
    fill, on = c["accent"], c["on_accent"]
    tick = (f'<path d="M4.5 9.2 7.6 12.2 13.5 5.8" fill="none" stroke="{on}" stroke-width="2.2" stroke-linecap="round" '
            'stroke-linejoin="round"/>')

    def box(f, s, w=1.5):
        return f'<rect x="1" y="1" width="16" height="16" rx="{r:.1f}" fill="{f}" stroke="{s}" stroke-width="{w}"/>'
    svgs = {
        "cb_off": box(c["panel2"], c["line2"]),
        "cb_off_hover": box(c["panel3"], c["accent"]),
        "cb_on": box(fill, fill, 0) + tick,
        "cb_dis": box(c["panel"], c["line"]),
        "cb_on_dis": box(c["line2"], c["line2"], 0) + tick,
        "cb_part": box(fill, fill, 0) + f'<path d="M5 9h8" stroke="{on}" stroke-width="2.2" stroke-linecap="round"/>',
        "rb_off": f'<circle cx="9" cy="9" r="7.5" fill="{c["panel2"]}" stroke="{c["line2"]}" stroke-width="1.5"/>',
        "rb_off_hover": f'<circle cx="9" cy="9" r="7.5" fill="{c["panel3"]}" stroke="{c["accent"]}" stroke-width="1.5"/>',
        "rb_on": f'<circle cx="9" cy="9" r="8" fill="{fill}"/><circle cx="9" cy="9" r="3.2" fill="{on}"/>',
        "rb_dis": f'<circle cx="9" cy="9" r="7.5" fill="{c["panel"]}" stroke="{c["line"]}" stroke-width="1.5"/>',
    }
    out = {}
    for k, body in svgs.items():
        txt = f'<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 18 18">{body}</svg>'
        f = d / f"{k}_{hashlib.sha1(txt.encode()).hexdigest()[:10]}.svg"
        if not f.exists():
            f.write_text(txt)
        out[k] = f.as_posix()
    return out


def stylesheet(name: str | None = None) -> str:
    c = colors(name)
    term = c["name"] == "terminal"
    fs = SIZES[_choice("ui_size", SIZES, "normal")]
    dn = DENSITIES[_choice("ui_density", DENSITIES, "comfortable")]
    rf = CORNERS[_choice("ui_corners", CORNERS, "sharp" if term else "rounded")]
    font = _choice("ui_font", FONTS, "monospace everywhere" if term else "system font")

    def R(r):
        return f"{max(0, round(r * rf))}px"

    def P(v, h):
        return f"{max(1, round(v * dn))}px {max(2, round(h * dn))}px"

    def px(v):
        return f"{int(v * fs / 13.0 + 0.5)}px"
    try:
        ind = _indicators(c, rf)
    except OSError:
        ind = None
    family = f"font-family: {MONO};" if font == "monospace everywhere" else ""
    data_font = f"font-family: {MONO};" if font != "system font" else ""
    if term:                                   # quiet graphite surfaces; the accent only marks what matters
        brand_bg, brand_fg = c["bg"], c["accent"]
        primary = f"background: {_rgba(c['accent'], 0.12)}; border: 1px solid {_rgba(c['accent'], 0.55)}; color: {c['accent']};"
        primary_hover = f"background: {_rgba(c['accent'], 0.22)}; border-color: {c['accent']};"
        accent_line = (f"qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {_rgba(c['accent'], 0.7)}, stop:0.25 {c['line']}, "
                       f"stop:1 {c['line']})")
        card_top, group_title, sel_bg, btn_hover = c["line2"], c["muted"], c["panel3"], c["muted"]
        field_bg, table_bg, table_alt = c["bg"], c["bg"], c["panel"]
        raised = c["panel2"]
    else:
        grad = f"qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 {c['grad1']}, stop:1 {c['grad2']})"
        brand_bg, brand_fg = grad, c["on_accent"]
        primary = f"background: {grad}; border: 1px solid transparent; color: {c['on_accent']};"
        primary_hover = f"border: 1px solid {c['accent']};"
        accent_line = f"qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c['grad1']}, stop:1 {c['grad2']})"
        card_top, group_title, btn_hover = c["accent"], c["accent"], c["accent"]
        sel_bg = f"qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {c['sel_a']}, stop:1 {c['sel_b']})"
        field_bg, table_bg, table_alt = c["panel2"], c["panel"], c["panel2"]
        raised = f"qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 {c['panel3']}, stop:1 {c['panel2']})"
    qss = f"""
    QWidget {{ background: {c['bg']}; color: {c['fg']}; font-size: {px(13)}; {family} }}
    QScrollArea#PageScroll, QScrollArea#PageScroll > QWidget > QWidget {{ background: {c['bg']}; border: none; }}

    #SidebarBox {{ background: {c['panel']}; border-right: 1px solid {c['line']}; }}
    #SidebarBox QWidget {{ background: transparent; }}
    QListWidget#Sidebar {{ background: transparent; border: none; outline: 0; padding: 4px 0; }}
    QListWidget#Sidebar::item {{ padding: {P(7, 10)}; border-radius: {R(8)}; margin: 1px 8px; color: {c['muted']};
        border-left: 3px solid transparent; }}
    QListWidget#Sidebar::item:selected {{ background: {sel_bg}; color: {c['fg']}; border-left: 3px solid {c['accent']};
        font-weight: 600; }}
    QListWidget#Sidebar::item:hover:!selected {{ background: {c['panel2']}; color: {c['fg']}; }}
    QListWidget#Sidebar::item:disabled {{ background: transparent; border-left: 3px solid transparent; }}
    #SidebarBox QLabel#Brand {{ background: {brand_bg}; color: {brand_fg}; font-size: {px(15)}; font-weight: 700;
        padding: 14px 14px; border: none; border-bottom: 1px solid {c['line']}; }}
    #SideFooter {{ color: {c['muted']}; font-size: {px(11)}; padding: 8px 12px; background: transparent; }}

    #TopBar {{ background: {c['panel']}; border-bottom: 1px solid {c['line']}; }}
    #TopBar QLabel {{ background: transparent; }}
    #AccentLine {{ background: {accent_line}; border: none; }}
    #PageTitle {{ font-size: {px(19)}; font-weight: 700; }}
    #Muted {{ color: {c['muted']}; }}
    QToolButton#IconButton {{ background: transparent; border: 1px solid transparent; border-radius: {R(8)}; padding: 5px; }}
    QToolButton#IconButton:hover {{ background: {c['panel3']}; border-color: {c['line2']}; }}

    #Card {{ background: {c['panel']}; border: 1px solid {c['line']}; border-top: 2px solid {card_top}; border-radius: {R(12)}; }}
    #Card:hover {{ border-color: {c['line2']}; border-top: 2px solid {c['accent']}; }}
    #CardValue {{ font-size: {px(27)}; font-weight: 800; color: {c['fg']}; background: transparent; }}
    #CardLabel {{ color: {c['muted']}; background: transparent; font-size: {px(11)}; font-weight: 600; letter-spacing: 1px; }}

    QGroupBox {{ border: 1px solid {c['line']}; border-radius: {R(10)}; margin-top: 16px; padding: {P(12, 10)};
        background: {c['panel']}; }}
    QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 1px 8px; color: {group_title}; font-weight: 700;
        background: {c['panel']}; border: 1px solid {c['line']}; border-radius: {R(6)}; }}
    QGroupBox QWidget {{ background: {c['panel']}; }}

    QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox, QDateTimeEdit, QDoubleSpinBox, QKeySequenceEdit {{
        background: {field_bg}; border: 1px solid {c['line2']}; border-radius: {R(8)}; padding: {P(5, 8)};
        selection-background-color: {c['accent']}; selection-color: {c['on_accent']}; }}
    QLineEdit:hover, QPlainTextEdit:hover, QComboBox:hover, QSpinBox:hover {{ border-color: {c['muted']}; }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus {{
        border: 1px solid {c['accent']}; }}
    QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ color: {c['muted']}; background: {c['panel']}; }}
    QComboBox::drop-down {{ border: none; width: 22px; }}
    QComboBox QAbstractItemView {{ background: {c['panel2']}; border: 1px solid {c['line2']}; padding: 4px;
        selection-background-color: {c['sel']}; outline: 0; }}

    QPushButton {{ background: {raised}; border: 1px solid {c['line2']}; border-radius: {R(8)}; padding: {P(6, 14)}; }}
    QPushButton:hover {{ border-color: {btn_hover}; background: {c['panel3']}; }}
    QPushButton:pressed {{ background: {c['panel2']}; }}
    QPushButton:disabled {{ color: {c['muted']}; background: {c['panel']}; border-color: {c['line']}; }}
    QPushButton#Primary {{ {primary} font-weight: 700; }}
    QPushButton#Primary:hover {{ {primary_hover} }}
    QPushButton#Primary:disabled {{ background: {c['panel3']}; color: {c['muted']}; border-color: {c['line']}; }}
    QPushButton#Danger {{ background: {c['danger']}; border-color: {c['danger']}; color: white; font-weight: 600; }}

    QTableView, QTreeView, QListView, QTreeWidget, QListWidget, QTableWidget {{ background: {table_bg};
        alternate-background-color: {table_alt}; border: 1px solid {c['line']}; border-radius: {R(10)};
        gridline-color: {c['line']}; selection-background-color: {c['sel']}; selection-color: {c['fg']}; outline: 0; }}
    QTableView, QTreeView, QTableWidget, QTreeWidget {{ {data_font} }}
    QTableView::item:selected, QTreeView::item:selected, QListView::item:selected {{ background: {c['sel']}; color: {c['fg']}; }}
    QTableView::item:hover, QTreeView::item:hover {{ background: {c['panel3']}; }}
    QHeaderView {{ background: transparent; }}
    QHeaderView::section {{ background: {c['panel2']}; color: {c['muted']}; border: none; border-right: 1px solid {c['line']};
        border-bottom: 1px solid {c['line2']}; padding: {P(6, 8)}; font-weight: 700; font-size: {px(12)}; }}
    QHeaderView::section:hover {{ color: {c['fg']}; }}
    QTableCornerButton::section {{ background: {c['panel2']}; border: none; }}

    QTabWidget::pane {{ border: 1px solid {c['line']}; border-radius: {R(10)}; top: -1px; background: {c['panel']}; }}
    QTabBar::tab {{ background: transparent; padding: {P(7, 16)}; margin-right: 2px; border-top-left-radius: {R(8)};
        border-top-right-radius: {R(8)}; border-bottom: 2px solid transparent; color: {c['muted']}; font-weight: 600; }}
    QTabBar::tab:hover {{ color: {c['fg']}; background: {c['panel2']}; }}
    QTabBar::tab:selected {{ color: {c['fg']}; background: {c['panel2']}; border-bottom: 2px solid {c['accent']}; }}

    QProgressBar {{ background: {c['panel2']}; border: 1px solid {c['line']}; border-radius: {R(7)}; text-align: center;
        height: 14px; color: {c['fg']}; font-size: {px(11)}; }}
    QProgressBar::chunk {{ background: {c['accent']}; border-radius: {R(6)}; }}
    QStatusBar {{ background: {c['panel']}; border-top: 1px solid {c['line']}; color: {c['muted']}; }}
    QStatusBar QLabel {{ background: transparent; padding: 2px 8px; }}
    QSplitter::handle {{ background: {c['line']}; }}
    QSplitter::handle:hover {{ background: {c['accent']}; }}
    QSplitter::handle:horizontal {{ width: 3px; }}
    QSplitter::handle:vertical {{ height: 3px; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
    QScrollBar::handle:vertical {{ background: {c['line2']}; border-radius: {R(4)}; min-height: 28px; }}
    QScrollBar::handle:vertical:hover {{ background: {c['muted']}; }}
    QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
    QScrollBar::handle:horizontal {{ background: {c['line2']}; border-radius: {R(4)}; min-width: 28px; }}
    QScrollBar::handle:horizontal:hover {{ background: {c['muted']}; }}
    QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ width: 0; height: 0; background: none; }}
    QToolTip {{ background: {c['panel3']}; color: {c['fg']}; border: 1px solid {c['line2']}; border-radius: {R(6)}; padding: 5px 8px; }}
    QMenu {{ background: {c['panel2']}; border: 1px solid {c['line2']}; border-radius: {R(10)}; padding: 5px; }}
    QMenu::item {{ padding: {P(6, 14)}; padding-right: 22px; border-radius: {R(6)}; background: transparent; }}
    QMenu::item:selected {{ background: {c['sel']}; color: {c['fg']}; }}
    QMenu::item:disabled {{ color: {c['muted']}; }}
    QMenu::separator {{ height: 1px; background: {c['line']}; margin: 4px 8px; }}
    QDialog {{ background: {c['bg']}; }}
    QMessageBox QLabel {{ background: transparent; }}
    QCheckBox, QRadioButton {{ spacing: 7px; background: transparent; }}
    #Toast {{ background: {c['panel3']}; border: 1px solid {c['line2']}; border-left: 3px solid {c['accent']}; border-radius: {R(10)};
        padding: 10px 16px; font-weight: 600; }}
    QPushButton#Swatch {{ border: 2px solid {c['line2']}; border-radius: 13px; min-width: 22px; max-width: 22px; min-height: 22px;
        max-height: 22px; padding: 0; }}
    QPushButton#Swatch:checked {{ border: 2px solid {c['fg']}; }}
    """
    if ind:
        qss += f"""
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
    """
    return qss


def palette(name: str | None = None) -> QPalette:
    c = colors(name)
    p = QPalette()
    for role, key in ((QPalette.Window, "bg"), (QPalette.Base, "panel"), (QPalette.AlternateBase, "panel2"), (QPalette.Text, "fg"),
                      (QPalette.WindowText, "fg"), (QPalette.Button, "panel2"), (QPalette.ButtonText, "fg"), (QPalette.Highlight, "accent"),
                      (QPalette.ToolTipBase, "panel3"), (QPalette.ToolTipText, "fg"), (QPalette.PlaceholderText, "muted"),
                      (QPalette.Link, "accent"), (QPalette.Mid, "line"), (QPalette.Midlight, "line2")):
        p.setColor(role, QColor(c[key]))
    p.setColor(QPalette.HighlightedText, QColor(c["on_accent"]))
    for role in (QPalette.Text, QPalette.WindowText, QPalette.ButtonText):
        p.setColor(QPalette.Disabled, role, QColor(c["muted"]))
    return p
