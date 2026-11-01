"""Read-only hex viewer for files of any size (only the visible window is read from disk)."""
from __future__ import annotations

import math
from pathlib import Path

from PySide6.QtCore import QRect, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QFontMetrics, QPainter
from PySide6.QtWidgets import (QAbstractScrollArea, QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSplitter,
                               QTabWidget, QVBoxLayout, QWidget)

from dft.core.safety import open_readonly
from dft.gui.theme import colors
from dft.gui.widgets import DataTable, PathEdit, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox


class HexView(QAbstractScrollArea):
    offset_clicked = Signal(int)

    def __init__(self, theme="dark"):
        super().__init__()
        self.c = colors(theme)
        self.path = None
        self.size = 0
        self.fh = None
        self.bpl = 16
        self.sel = (-1, 0)            # highlighted (offset, length)
        f = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        f.setPointSize(10)
        self.setFont(f)
        self.fm = QFontMetrics(f)
        self.cw = self.fm.horizontalAdvance("0")
        self.lh = self.fm.height() + 2
        self.viewport().setCursor(Qt.IBeamCursor)

    def open(self, path: str):
        self.close_file()
        self.path = path
        self.size = Path(path).stat().st_size
        self.fh = open_readonly(path)
        self.verticalScrollBar().setValue(0)
        self._update_scroll()
        self.viewport().update()

    def close_file(self):
        if self.fh:
            self.fh.close()
        self.fh = None

    def lines(self):
        return (self.size + self.bpl - 1) // self.bpl

    def visible_lines(self):
        return max(1, self.viewport().height() // self.lh)

    def _update_scroll(self):
        # scrollbar values are ints; for very large files each step may represent several lines
        total = self.lines()
        self.scale = max(1, math.ceil(total / 2_000_000_000))
        self.verticalScrollBar().setRange(0, max(0, (total - self.visible_lines()) // self.scale + 1))
        self.verticalScrollBar().setPageStep(max(1, self.visible_lines() // self.scale))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._update_scroll()

    def top_line(self):
        return self.verticalScrollBar().value() * getattr(self, "scale", 1)

    def goto(self, offset: int, length: int = 1):
        self.sel = (offset, length)
        line = offset // self.bpl
        self.verticalScrollBar().setValue(max(0, (line - 3) // getattr(self, "scale", 1)))
        self.viewport().update()

    def paintEvent(self, e):
        p = QPainter(self.viewport())
        p.fillRect(self.viewport().rect(), QColor(self.c["panel"]))
        if not self.fh:
            p.setPen(QColor(self.c["muted"]))
            p.drawText(self.viewport().rect(), Qt.AlignCenter, "Open a file to view (read-only)")
            return
        first = self.top_line()
        n = self.visible_lines() + 1
        start = first * self.bpl
        self.fh.seek(start)
        data = self.fh.read(n * self.bpl)
        ox = 8
        hx = ox + self.cw * 13
        ax = hx + self.cw * (self.bpl * 3 + 2)
        s0, sl = self.sel
        for i in range(n):
            chunk = data[i * self.bpl:(i + 1) * self.bpl]
            if not chunk:
                break
            y = i * self.lh + self.fm.ascent() + 2
            off = start + i * self.bpl
            p.setPen(QColor(self.c["muted"]))
            p.drawText(ox, y, f"{off:012X}")
            for j, b in enumerate(chunk):
                o = off + j
                x = hx + j * 3 * self.cw + (self.cw if j >= 8 else 0)
                if s0 <= o < s0 + sl:
                    p.fillRect(QRect(x - 2, y - self.fm.ascent(), self.cw * 2 + 4, self.lh), QColor(self.c["sel"]))
                    p.fillRect(QRect(ax + j * self.cw, y - self.fm.ascent(), self.cw, self.lh), QColor(self.c["sel"]))
                p.setPen(QColor(self.c["muted"] if b == 0 else self.c["fg"] if 32 <= b < 127 else self.c["accent2"]))
                p.drawText(x, y, f"{b:02X}")
                p.setPen(QColor(self.c["fg"] if 32 <= b < 127 else self.c["muted"]))
                p.drawText(ax + j * self.cw, y, chr(b) if 32 <= b < 127 else ".")

    def mousePressEvent(self, e):
        if not self.fh:
            return
        line = self.top_line() + int(e.position().y() // self.lh)
        x = e.position().x()
        hx = 8 + self.cw * 13
        ax = hx + self.cw * (self.bpl * 3 + 2)
        col = int((x - ax) // self.cw) if x >= ax else int((x - hx) // (3 * self.cw)) if x >= hx else 0
        off = line * self.bpl + max(0, min(self.bpl - 1, col))
        if off < self.size:
            self.sel = (off, 1)
            self.offset_clicked.emit(off)
            self.viewport().update()

    def wheelEvent(self, e):
        steps = -e.angleDelta().y() // 40
        self.verticalScrollBar().setValue(self.verticalScrollBar().value() + steps)


class EntropyStrip(QWidget):
    clicked = Signal(int)

    def __init__(self, theme):
        super().__init__()
        self.c = colors(theme)
        self.values, self.step, self.size = [], 1, 0
        self.setFixedWidth(42)
        self.setToolTip("Block entropy (0-8 bits/byte); click to jump. Red = high entropy (compressed/encrypted)")

    def set(self, values, step, size):
        self.values, self.step, self.size = values, step, size
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(self.c["panel2"]))
        if not self.values:
            return
        h = self.height() / len(self.values)
        for i, v in enumerate(self.values):
            t = v / 8.0
            col = QColor.fromHsvF(max(0.0, 0.66 - 0.66 * t), 0.8, 0.35 + 0.6 * t)
            p.fillRect(QRect(0, int(i * h), int(self.width() * t) + 2, max(1, int(h + 1))), col)

    def mousePressEvent(self, e):
        if self.values:
            i = int(e.position().y() / self.height() * len(self.values))
            self.clicked.emit(min(self.size - 1, i * self.step))


class HexWorkspace(Workspace):
    title = "Hex viewer"
    subtitle = "Read-only hex/ASCII view of large files, search, entropy map and binary comparison"

    def __init__(self, state, main):
        super().__init__(state, main)
        theme = state.settings().get("theme", "terminal")
        lay = vbox(self)
        top = QHBoxLayout()
        self.path = PathEdit()
        ob = QPushButton("Open")
        ob.setObjectName("Primary")
        ob.clicked.connect(self.open)
        self.ev = QComboBox()
        self.ev.setMinimumWidth(260)
        evb = QPushButton("Open evidence")
        evb.clicked.connect(self.open_evidence)
        top.addWidget(self.path, 1)
        top.addWidget(ob)
        top.addWidget(self.ev)
        top.addWidget(evb)
        lay.addLayout(top)
        bar = QHBoxLayout()
        self.goto_edit = QLineEdit()
        self.goto_edit.setPlaceholderText("offset (dec or 0xHEX)")
        self.goto_edit.returnPressed.connect(self.goto)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("search: hex bytes (4D 5A 90 00) or text")
        self.search_edit.returnPressed.connect(self.search)
        self.mode = QComboBox()
        self.mode.addItems(["hex", "ascii", "utf-16le"])
        sb = QPushButton("Search")
        sb.clicked.connect(self.search)
        self.info = QLabel()
        self.info.setObjectName("Muted")
        bar.addWidget(QLabel("Go to"))
        bar.addWidget(self.goto_edit)
        bar.addWidget(self.search_edit, 1)
        bar.addWidget(self.mode)
        bar.addWidget(sb)
        bar.addWidget(self.info)
        lay.addLayout(bar)
        sp = QSplitter()
        self.hex = HexView(theme)
        self.hex.offset_clicked.connect(self._clicked)
        self.strip = EntropyStrip(theme)
        self.strip.clicked.connect(lambda o: self.hex.goto(o))
        hx = QWidget()
        hl = QHBoxLayout(hx)
        hl.setContentsMargins(0, 0, 0, 0)
        hl.addWidget(self.hex, 1)
        hl.addWidget(self.strip)
        sp.addWidget(hx)
        self.side = QTabWidget()
        self.hits = DataTable(columns=["offset", "hex"])
        self.hits.view.doubleClicked.connect(self._hit)
        self.inspect = QLabel()
        self.inspect.setAlignment(Qt.AlignTop)
        self.inspect.setTextInteractionFlags(Qt.TextSelectableByMouse)
        cmpw = QWidget()
        cl = QVBoxLayout(cmpw)
        self.other = PathEdit()
        cb = QPushButton("Compare with current file")
        cb.clicked.connect(self.compare)
        self.diff = DataTable(columns=["offset_hex", "length", "a_preview", "b_preview"])
        self.diff.view.doubleClicked.connect(self._diff_hit)
        self.diff_info = QLabel()
        self.diff_info.setWordWrap(True)
        cl.addWidget(self.other)
        cl.addWidget(cb)
        cl.addWidget(self.diff_info)
        cl.addWidget(self.diff, 1)
        self.side.addTab(self.inspect, "Data inspector")
        self.side.addTab(self.hits, "Search hits")
        self.side.addTab(cmpw, "Compare")
        sp.addWidget(self.side)
        sp.setSizes([900, 380])
        lay.addWidget(sp, 1)

    def refresh(self):
        self.ev.clear()
        if self.state.case_id:
            from dft.evidence.manager import EvidenceManager
            for e in EvidenceManager(self.state.db).list(self.state.case_id):
                if Path(e["storage_path"]).is_file():
                    self.ev.addItem(f"{e['id']} - {e['name']}", e["storage_path"])

    def open_evidence(self):
        p = self.ev.currentData()
        if p:
            self.path.setText(p)
            self.open()

    def open(self, path=None):
        p = path or self.path.text()
        if not p or not Path(p).is_file():
            return error(self, "Choose an existing file.")
        self.hex.open(p)
        size = self.hex.size
        self.info.setText(f"{size:,} bytes · read-only")
        from dft.modules.file_forensics.identify import block_entropy
        mb = 1024
        step = max(4096, (size // mb) // 4096 * 4096 or 4096)

        def done(vals):
            self.strip.set(vals, step, size)
        self.main.run_task(Task("Entropy map", lambda progress=None, cancelled=None: block_entropy(p, 4096, mb)), done, quiet=True)
        self._clicked(0)

    def goto(self):
        t = self.goto_edit.text().strip()
        try:
            off = int(t, 16) if t.lower().startswith("0x") else int(t)
        except ValueError:
            return error(self, "Invalid offset")
        if 0 <= off < self.hex.size:
            self.hex.goto(off)
            self._clicked(off)

    def search(self):
        if not self.hex.path:
            return
        t = self.search_edit.text()
        from dft.modules.file_forensics.binary import parse_hex_pattern, search_file
        try:
            pat = parse_hex_pattern(t) if self.mode.currentText() == "hex" else t.encode("utf-16-le" if self.mode.currentText() == "utf-16le" else "latin-1")
        except (ValueError, UnicodeEncodeError) as e:
            return error(self, str(e))
        path = self.hex.path

        def done(hits):
            self.hits.set_rows([{"offset": h, "hex": f"0x{h:X}"} for h in hits], ["offset", "hex"])
            self.side.setCurrentWidget(self.hits)
            if hits:
                self.hex.goto(hits[0], len(pat))
            self.notify(f"{len(hits)} hit(s){' (limit reached)' if len(hits) >= 10000 else ''}")
        self.main.run_task(Task("Hex search", lambda progress=None, cancelled=None: search_file(path, pat, 0, 10000, cancelled)), done, quiet=True)
        self._patlen = len(pat)

    def _hit(self, *_):
        r = self.hits.current_row()
        if r:
            self.hex.goto(r["offset"], getattr(self, "_patlen", 1))

    def _clicked(self, off):
        import struct
        self.hex.fh.seek(off)
        b = self.hex.fh.read(16)
        rows = [("Offset", f"{off:,} (0x{off:X})")]
        def u(fmt, n):
            return str(struct.unpack(fmt, b[:n])[0]) if len(b) >= n else "-"
        rows += [("uint8", u("<B", 1)), ("int8", u("<b", 1)), ("uint16 LE", u("<H", 2)), ("uint16 BE", u(">H", 2)),
                 ("uint32 LE", u("<I", 4)), ("uint32 BE", u(">I", 4)), ("int32 LE", u("<i", 4)), ("uint64 LE", u("<Q", 8)),
                 ("float32 LE", u("<f", 4)), ("float64 LE", u("<d", 8))]
        if len(b) >= 8:
            from dft.core.timeutil import from_filetime, from_unix
            v = struct.unpack("<Q", b[:8])[0]
            try:
                rows.append(("FILETIME", from_filetime(v).iso() or "-"))
            except Exception:
                pass
            try:
                rows.append(("Unix time (uint32)", from_unix(struct.unpack('<I', b[:4])[0]).iso() or "-"))
            except Exception:
                pass
        self.inspect.setText("<table cellpadding=3>" + "".join(f"<tr><td><b>{k}</b></td><td><code>{v}</code></td></tr>" for k, v in rows)
                             + "</table>")

    def compare(self):
        a, b = self.hex.path, self.other.text()
        if not a or not b or not Path(b).is_file():
            return error(self, "Open a file and choose a second file to compare.")
        from dft.modules.file_forensics.binary import binary_diff

        def done(d):
            rows = []
            with open_readonly(a) as fa, open_readonly(b) as fb:
                for off, ln in d.get("diff_ranges", [])[:5000]:
                    fa.seek(off)
                    fb.seek(off)
                    rows.append({"offset": off, "offset_hex": f"0x{off:X}", "length": ln, "a_preview": fa.read(min(ln, 16)).hex(" "),
                                 "b_preview": fb.read(min(ln, 16)).hex(" ")})
            self.diff.set_rows(rows, ["offset_hex", "length", "a_preview", "b_preview"])
            self.diff_info.setText(", ".join(f"{k}: {v}" for k, v in d.items() if k != "diff_ranges"))
        self.main.run_task(Task("Binary compare", lambda progress=None, cancelled=None: binary_diff(a, b)), done, quiet=True)

    def _diff_hit(self, *_):
        r = self.diff.current_row()
        if r:
            self.hex.goto(r["offset"], r["length"])
