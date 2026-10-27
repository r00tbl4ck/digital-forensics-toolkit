"""Reverse-engineering workspaces: disassembler/decompiler, dynamic analysis, emulator debugger, memory scanner."""
from __future__ import annotations

import re
import tempfile
from html import escape
from pathlib import Path

from PySide6.QtCore import QObject, QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import (QBrush, QColor, QFont, QFontDatabase, QKeySequence, QPainter, QPen, QShortcut, QSyntaxHighlighter,
                           QTextCharFormat, QTextCursor)
from PySide6.QtWidgets import (QAbstractItemView, QButtonGroup, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QGraphicsScene,
                               QMenu,
                               QGraphicsView, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QInputDialog, QLabel, QLineEdit,
                               QListWidget, QListWidgetItem, QPlainTextEdit, QPushButton, QRadioButton, QSpinBox, QSplitter,
                               QTableWidget, QTableWidgetItem, QTabWidget, QTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget)

from dft.gui.theme import colors
from dft.gui.widgets import DataTable, PathEdit, ResultView, confirm, error
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox

ADHOC = "__adhoc__"


def mono() -> QFont:
    f = QFontDatabase.systemFont(QFontDatabase.FixedFont)
    f.setPointSizeF(max(9.0, f.pointSizeF()))
    return f


def hrow(*items) -> QHBoxLayout:
    """Horizontal layout from widgets; an int adds stretch with that factor, None adds stretch."""
    lay = QHBoxLayout()
    for x in items:
        if x is None:
            lay.addStretch()
        elif isinstance(x, int):
            lay.addStretch(x)
        else:
            lay.addWidget(x)
    return lay


def parse_addr(text: str) -> int:
    t = text.strip().lower().replace("`", "")
    if t.startswith("0x"):
        return int(t, 16)
    if re.fullmatch(r"[0-9a-f]+", t) and re.search(r"[a-f]", t):
        return int(t, 16)
    return int(t, 0) if t.isdigit() else int(t, 16)


# ---------------------------------------------------------------- shared widgets
class SampleSelector(QWidget):
    """Choose a case evidence item (file) or an ad-hoc file."""
    changed = Signal()

    def __init__(self, state, label="Sample"):
        super().__init__()
        self.state = state
        self.combo = QComboBox()
        self.combo.setMinimumWidth(320)
        self.path = PathEdit(placeholder="file to analyse")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(QLabel(label))
        lay.addWidget(self.combo, 1)
        lay.addWidget(self.path, 2)
        self.combo.currentIndexChanged.connect(self._changed)

    def reload(self):
        sel = self.combo.currentData()
        self.combo.blockSignals(True)
        self.combo.clear()
        if self.state.case_id:
            from dft.evidence.manager import EvidenceManager
            for e in EvidenceManager(self.state.db).list(self.state.case_id):
                self.combo.addItem(f"{e['id']} - {e['name']}", e["id"])
        self.combo.addItem("Ad-hoc file (results not stored in a case)", ADHOC)
        i = self.combo.findData(sel)
        self.combo.setCurrentIndex(i if i >= 0 else 0)
        self.combo.blockSignals(False)
        self._changed()

    def _changed(self, *_):
        adhoc = self.combo.currentData() == ADHOC
        self.path.edit.setPlaceholderText("file to analyse" if adhoc else "optional: a file inside a folder evidence item")
        self.changed.emit()

    def evidence_id(self) -> str | None:
        d = self.combo.currentData()
        return None if d in (ADHOC, None) else d

    def resolve(self) -> tuple[str, str | None]:
        """(absolute file path, evidence id or None); raises ValueError with a message for the user."""
        ev = self.evidence_id()
        sub = self.path.text().strip()
        if ev is None:
            if not sub or not Path(sub).is_file():
                raise ValueError("Choose a file to analyse.")
            return str(Path(sub).resolve()), None
        from dft.evidence.manager import EvidenceManager
        rec = EvidenceManager(self.state.db).require(ev)
        base = Path(rec["storage_path"])
        if base.is_file():
            return str(base), ev
        if not sub:
            raise ValueError("This evidence item is a folder: choose a file inside it.")
        p = Path(sub).resolve()
        if base.resolve() not in p.parents or not p.is_file():
            raise ValueError("The chosen file is not inside the selected evidence item.")
        return str(p), ev


class AsmHighlighter(QSyntaxHighlighter):
    def __init__(self, doc, theme="dark"):
        super().__init__(doc)
        dark = theme != "light"

        def fmt(c, bold=False):
            f = QTextCharFormat()
            f.setForeground(QColor(c))
            if bold:
                f.setFontWeight(QFont.Bold)
            return f
        self.rules = [
            (re.compile(r"^\s*[0-9a-f]{6,16}\b"), fmt("#64748b")),
            (re.compile(r"\b(call|jmp|ret|retn|j[a-z]{1,3}|loop[a-z]*|bl|b|br|blr|bx)\b"), fmt("#f59e0b" if dark else "#b45309", True)),
            (re.compile(r"\b(push|pop|mov[a-z]*|lea|xor|and|or|add|sub|cmp|test|inc|dec|shl|shr|sar|imul|mul|div|idiv|nop|int3)\b"),
             fmt("#60a5fa" if dark else "#1d4ed8")),
            (re.compile(r"\b0x[0-9a-f]+\b"), fmt("#a78bfa" if dark else "#7c3aed")),
            (re.compile(r"^\s*(loc|sub)_[0-9a-f]+:|^[A-Za-z_?@$][\w@?$.]*:\s*$"), fmt("#22c55e", True)),
            (re.compile(r";.*$"), fmt("#4ade80" if dark else "#15803d")),
        ]

    def highlightBlock(self, text):
        for rx, f in self.rules:
            for m in rx.finditer(text):
                self.setFormat(m.start(), m.end() - m.start(), f)


class CHighlighter(QSyntaxHighlighter):
    KW = r"\b(if|else|while|for|do|return|goto|break|continue|switch|case|default|sizeof|struct|union|typedef|void|int|uint|" \
         r"char|uchar|short|ushort|long|ulong|longlong|ulonglong|undefined\d*|bool|code|byte|word|dword|qword|float|double|" \
         r"unsigned|signed|const|static|extern|HANDLE|LPVOID|DWORD|BOOL)\b"

    def __init__(self, doc):
        super().__init__(doc)
        mk = lambda c: (lambda f: (f.setForeground(QColor(c)), f)[1])(QTextCharFormat())
        self.rules = [(re.compile(self.KW), mk("#f59e0b")), (re.compile(r"\b0x[0-9a-fA-F]+\b|\b\d+\b"), mk("#a78bfa")),
                      (re.compile(r'"(?:[^"\\]|\\.)*"'), mk("#4ade80")), (re.compile(r"\b(FUN|DAT|LAB|PTR)_[0-9a-fA-F]+\b"), mk("#60a5fa")),
                      (re.compile(r"//.*$|/\*.*?\*/"), mk("#64748b"))]

    def highlightBlock(self, text):
        for rx, f in self.rules:
            for m in rx.finditer(text):
                self.setFormat(m.start(), m.end() - m.start(), f)


class CFGView(QGraphicsView):
    """Layered control-flow graph of one function (green = branch taken, red = fall-through, blue = jump)."""
    block_clicked = Signal(int)

    def __init__(self, theme="dark"):
        super().__init__()
        self.c = colors(theme)
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.Antialiasing)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self.setBackgroundBrush(QColor(self.c["bg"]))
        self.font = mono()

    def wheelEvent(self, e):
        f = 1.15 if e.angleDelta().y() > 0 else 1 / 1.15
        self.scale(f, f)

    def show_function(self, func, max_blocks=400, max_lines=18):
        from dft.re.disasm import format_insn  # noqa: F401
        sc = self.scene()
        sc.clear()
        if not func or not func.blocks:
            return
        blocks = func.blocks
        entry = func.address if func.address in blocks else min(blocks)
        layer, order = {entry: 0}, [entry]
        i = 0
        while i < len(order):
            b = order[i]
            i += 1
            for s in blocks[b].succs:
                if s in blocks and s not in layer:
                    layer[s] = layer[b] + 1
                    order.append(s)
        for b in sorted(blocks):
            if b not in layer:
                layer[b] = max(layer.values()) + 1
                order.append(b)
        order = order[:max_blocks]
        rows: dict[int, list[int]] = {}
        for b in order:
            rows.setdefault(layer[b], []).append(b)
        rects = {}
        y = 0.0
        pen = QPen(QColor(self.c["line"]))
        for ly in sorted(rows):
            x = 0.0
            hmax = 0.0
            for b in rows[ly]:
                ins = blocks[b].insns
                lines = [f"{b:x}:"] + [f"  {i.mnemonic} {i.op_str}" + (f"  ; {i.comment[:40]}" if i.comment else "")
                                         for i in ins[:max_lines]]
                if len(ins) > max_lines:
                    lines.append(f"  … {len(ins) - max_lines} more")
                t = sc.addText("\n".join(lines), self.font)
                t.setDefaultTextColor(QColor(self.c["fg"]))
                br = t.boundingRect()
                w, h = br.width() + 10, br.height() + 6
                r = sc.addRect(QRectF(x, y, w, h), pen, QBrush(QColor(self.c["panel2"] if b != entry else self.c["sel"])))
                r.setZValue(-1)
                t.setPos(x + 5, y + 3)
                rects[b] = QRectF(x, y, w, h)
                x += w + 40
                hmax = max(hmax, h)
            y += hmax + 60
        # center rows
        width = max(r.right() for r in rects.values())
        for ly, bs in rows.items():
            row_w = max(rects[b].right() for b in bs) - min(rects[b].left() for b in bs)
            dx = (width - row_w) / 2
            for b in bs:
                rects[b].translate(dx, 0)
        sc.clear()
        for b in order:                               # redraw at centred positions
            ins = blocks[b].insns
            lines = [f"{b:x}:"] + [f"  {i.mnemonic} {i.op_str}" + (f"  ; {i.comment[:40]}" if i.comment else "")
                                     for i in ins[:max_lines]]
            if len(ins) > max_lines:
                lines.append(f"  … {len(ins) - max_lines} more")
            r = rects[b]
            box = sc.addRect(r, pen, QBrush(QColor(self.c["panel2"] if b != entry else self.c["sel"])))
            box.setZValue(-1)
            t = sc.addText("\n".join(lines), self.font)
            t.setDefaultTextColor(QColor(self.c["fg"]))
            t.setPos(r.left() + 5, r.top() + 3)
        for b in order:
            last = blocks[b].insns[-1]
            for s in blocks[b].succs:
                if s not in rects:
                    continue
                col = "#3b82f6" if last.kind == "jmp" else ("#22c55e" if s == last.target else "#ef4444") if last.kind == "jcc" else "#8b9bb0"
                a, z = rects[b], rects[s]
                p1 = QPointF(a.center().x(), a.bottom())
                p2 = QPointF(z.center().x(), z.top())
                pe = QPen(QColor(col), 1.6)
                if z.top() <= a.top():           # back edge (loop)
                    pe.setStyle(Qt.DashLine)
                sc.addLine(p1.x(), p1.y(), p2.x(), p2.y(), pe)
                sc.addEllipse(p2.x() - 3, p2.y() - 3, 6, 6, pe, QBrush(QColor(col)))
        self.setSceneRect(sc.itemsBoundingRect().adjusted(-40, -40, 40, 40))
        self.resetTransform()
        vr = self.viewport().rect()
        sr = self.sceneRect()
        if sr.width() < vr.width() * 2.5 and sr.height() < vr.height() * 2.5:
            self.fitInView(sr, Qt.KeepAspectRatio)
            if self.transform().m11() > 1:
                self.resetTransform()
        e = rects[entry]
        self.centerOn(e.center().x(), e.top() + min(self.viewport().height() / 2 - 20, e.height()))


# ---------------------------------------------------------------- disassembler / decompiler
class DisassemblerWorkspace(Workspace):
    title = "Disassembler & decompiler"
    subtitle = "Functions, control-flow graphs, cross-references, embedded payloads and Ghidra decompilation - static, nothing is executed"
    topics = ("evidence",)

    def __init__(self, state, main):
        super().__init__(state, main)
        self.bin = self.dis = None
        self.payloads = []
        self.cur_func = None
        self.history: list[int] = []
        self.line_insn: dict[int, object] = {}
        self.ghidra_meta = None
        theme = state.settings().get("theme", "dark")
        lay = vbox(self)
        self.sample = SampleSelector(state)
        go = QPushButton("Analyze")
        go.setObjectName("Primary")
        go.clicked.connect(self.analyze)
        save = QPushButton("Save analysis to case")
        save.setToolTip("Runs the re.static module through the case so results, payloads and IOCs are stored with chain of custody")
        save.clicked.connect(self.save_to_case)
        lay.addLayout(hrow(self.sample, go, save))
        self.info = QLabel("Choose a sample and press Analyze.")
        self.info.setObjectName("Muted")
        self.info.setWordWrap(True)
        self.addr = QLineEdit()
        self.addr.setPlaceholderText("Go to address or function name (Enter)")
        self.addr.returnPressed.connect(self.goto)
        back = QPushButton("◀ Back")
        back.clicked.connect(self.back)
        self.auto_c = QCheckBox("C code side by side (Ghidra)")
        self.auto_c.setToolTip("Decompile each function you open automatically. The first time per file Ghidra analyses the whole "
                               "program in the background (can take minutes); after that it is cached.")
        self.auto_c.setChecked(True)
        self.auto_c.toggled.connect(self._toggle_side)
        lay.addLayout(hrow(self.info, 1, self.auto_c, self.addr, back))
        split = QSplitter()
        # left: navigation tabs
        self.left = QTabWidget()
        self.funcs = DataTable(columns=["address", "name", "size", "blocks", "callers", "api_calls"])
        self.funcs.view.doubleClicked.connect(lambda *_: self._open_row(self.funcs))
        self.imports = DataTable(columns=["slot", "import", "references"])
        self.imports.view.doubleClicked.connect(lambda *_: self._import_xrefs())
        self.strings = DataTable(columns=["address", "string", "referenced_by"])
        self.strings.view.doubleClicked.connect(lambda *_: self._string_xrefs())
        self.ptree = QTreeWidget()
        self.ptree.setHeaderLabels(["Payload", "Type", "Size", "SHA-256"])
        self.ptree.itemDoubleClicked.connect(self._payload_open)
        pw = QWidget()
        pl = QVBoxLayout(pw)
        pl.setContentsMargins(0, 0, 0, 0)
        pl.addWidget(self.ptree)
        pb = QPushButton("Open selected payload in disassembler")
        pb.clicked.connect(lambda: self._payload_open(self.ptree.currentItem()))
        pd = QPushButton("Dynamic analysis of selected payload")
        pd.clicked.connect(self._payload_dynamic)
        pl.addLayout(hrow(pb, pd))
        self.patcher = None
        xw = QWidget()
        xl = QVBoxLayout(xw)
        xl.setContentsMargins(0, 0, 0, 0)
        tip = QLabel("Right-click an instruction in the Disassembly to patch it. The original file is never changed: "
                     "<b>Save patched copy</b> writes a new file plus a .patches.json record.")
        tip.setWordWrap(True)
        tip.setObjectName("Muted")
        xl.addWidget(tip)
        self.patch_table = DataTable(columns=["address", "file_offset", "old", "new", "note"])
        self.patch_table.view.doubleClicked.connect(lambda *_: self._patch_goto())
        xl.addWidget(self.patch_table, 1)
        rv = QPushButton("Revert selected")
        rv.clicked.connect(self._patch_revert_selected)
        sv = QPushButton("Save patched copy…")
        sv.setObjectName("Primary")
        sv.clicked.connect(self.save_patched)
        xl.addLayout(hrow(rv, None, sv))
        for w, t in ((self.funcs, "Functions"), (self.imports, "Imports"), (self.strings, "Strings"), (pw, "Payloads"), (xw, "Patches")):
            self.left.addTab(w, t)
        split.addWidget(self.left)
        # centre
        self.center = QTabWidget()
        self.asm = QPlainTextEdit()
        self.asm.setReadOnly(True)
        self.asm.setFont(mono())
        self.asm.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.asm.mouseDoubleClickEvent = self._asm_double
        self.asm.setContextMenuPolicy(Qt.CustomContextMenu)
        self.asm.customContextMenuRequested.connect(self._asm_menu)
        AsmHighlighter(self.asm.document(), theme)
        self.graph = CFGView(theme)
        dw = QWidget()
        dl = QVBoxLayout(dw)
        dl.setContentsMargins(0, 0, 0, 0)
        self.dec_btn = QPushButton("Decompile current function with Ghidra")
        self.dec_btn.clicked.connect(self.decompile)
        self.dec_all = QCheckBox("first run: also decompile up to")
        self.dec_all.setChecked(True)
        self.dec_n = QSpinBox()
        self.dec_n.setRange(0, 100000)
        self.dec_n.setValue(3000)
        self.dec_status = QLabel()
        self.dec_status.setObjectName("Muted")
        dl.addLayout(hrow(self.dec_btn, self.dec_all, self.dec_n, QLabel("functions"), 1, self.dec_status))
        self.dec = QPlainTextEdit()
        self.dec.setReadOnly(True)
        self.dec.setFont(mono())
        self.dec.setLineWrapMode(QPlainTextEdit.NoWrap)
        CHighlighter(self.dec.document())
        dl.addWidget(self.dec)
        from dft.gui.workspaces.hexview import HexView
        self.hex = HexView(theme)
        self.side_c = QPlainTextEdit()
        self.side_c.setReadOnly(True)
        self.side_c.setFont(mono())
        self.side_c.setLineWrapMode(QPlainTextEdit.NoWrap)
        CHighlighter(self.side_c.document())
        self.asm_split = QSplitter()
        self.asm_split.addWidget(self.asm)
        self.asm_split.addWidget(self.side_c)
        self.asm_split.setSizes([540, 440])
        self.c_cache: dict[int, dict] = {}
        self.ghidra_state = None          # None / running / ready / unavailable / failed
        self._dec_pending: set[int] = set()
        self.center.addTab(self.asm_split, "Disassembly")
        self.center.addTab(self.graph, "Graph")
        self.center.addTab(dw, "Decompiler")
        self.center.addTab(self.hex, "Hex")
        split.addWidget(self.center)
        # right: cross references
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        self.xinfo = QLabel()
        self.xinfo.setWordWrap(True)
        rl.addWidget(self.xinfo)
        self.xrefs = QListWidget()
        self.xrefs.itemDoubleClicked.connect(self._xref_go)
        rl.addWidget(QLabel("<b>Cross-references</b> (double-click to follow)"))
        rl.addWidget(self.xrefs, 1)
        split.addWidget(right)
        split.setSizes([280, 980, 260])
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 4)
        split.setStretchFactor(2, 1)
        self.left.setMinimumWidth(200)
        self._main_split = split
        lay.addWidget(split, 1)

    def refresh(self):
        self.sample.reload()

    def showEvent(self, e):
        super().showEvent(e)
        if not getattr(self, "_sized", False):          # apply proportions once the real width is known
            self._sized = True
            w = max(self._main_split.width(), 1000)
            self._main_split.setSizes([int(w * 0.2), int(w * 0.62), int(w * 0.18)])

    # ------------------------------------------------------------------ analysis
    def analyze(self, path: str | None = None):
        try:
            p = path or self.sample.resolve()[0]
        except ValueError as e:
            return error(self, str(e))

        def work(progress=None, cancelled=None):
            from dft.core.config import data_home
            from dft.core.hashing import hash_file
            from dft.re.binary import load
            from dft.re.disasm import Disassembler
            from dft.re.extract import Extractor
            b = load(p)
            d = Disassembler(b).analyze(progress, cancelled)
            sha = hash_file(p, ["sha256"])["sha256"]
            ex = Extractor(data_home() / "re_cache" / sha / "payloads", cancelled=cancelled)
            pays = ex.run(p)
            from dft.re.langdetect import detect
            with open(p, "rb") as fh:
                langs = detect(fh.read(), b)
            return b, d, pays, sha, langs
        self.main.run_task(Task(f"Disassemble {Path(p).name}", work), self._loaded)

    def _loaded(self, res):
        self.bin, self.dis, self.payloads, self.sha, self.langs = res
        from dft.re.patch import PatchError, Patcher
        try:
            self.patcher = Patcher(self.bin)
        except (PatchError, OSError):
            self.patcher = None
        self.patch_table.set_rows([])
        self.ghidra_meta = None
        self.c_cache, self.ghidra_state, self._dec_pending = {}, None, set()
        b, d = self.bin, self.dis
        self.info.setText(f"<b>{escape(Path(b.path).name)}</b> · {b.format} {b.arch} · entry "
                          f"{hex(b.entry) if b.entry is not None else '-'} · {len(d.functions)} functions · {len(b.imports)} imports · "
                          f"{len(d.strings)} strings · {max(0, len(self.payloads) - 1)} embedded payloads"
                          + "<br>Written in: " + ", ".join(f"<b>{escape(x.language)}</b> ({escape(x.toolchain)}, {x.confidence})"
                                                           for x in self.langs)
                          + (f" · <span style='color:#f59e0b'>{escape('; '.join(d.warnings)[:200])}</span>" if d.warnings else ""))
        self.info.setToolTip("\n\n".join(f"{x.language} - {x.toolchain} ({x.confidence})\nEvidence: {'; '.join(x.evidence)}\n"
                                         f"How to read it: {x.readable_source}" for x in self.langs))
        self.funcs.set_rows(d.summary_rows())
        imp_rows = []
        for slot, name in sorted(b.imports.items()):
            imp_rows.append({"slot": f"0x{slot:x}", "import": name, "references": len(d.xrefs.get(name, []))})
        self.imports.set_rows(imp_rows)
        srows = []
        for va, s in sorted(d.strings.items()):
            refs = d.xrefs.get(va, [])
            srows.append({"address": f"0x{va:x}", "string": s[:300],
                          "referenced_by": ", ".join(sorted({d.functions[f].name for _, f, _ in refs if f in d.functions}))[:200]})
        self.strings.set_rows(srows)
        self.ptree.clear()
        items = {}
        for p in self.payloads:
            label = Path(p.note).name if p.kind == "root" else f"#{p.id} {p.kind}: {p.note[:70]}"
            it = QTreeWidgetItem([label, p.type, f"{p.size:,}", p.sha256])
            it.setData(0, Qt.UserRole, p.id)
            (items[p.parent].addChild(it) if p.parent in items else self.ptree.addTopLevelItem(it))
            items[p.id] = it
        self.ptree.expandAll()
        for i in range(4):
            self.ptree.resizeColumnToContents(i)
        try:
            self.hex.open(b.path)
        except Exception:
            pass
        self.history.clear()
        start = b.entry if b.entry in d.functions else (min(d.functions) if d.functions else None)
        if start is not None:
            self.show_function(start, remember=False)
        else:
            self.asm.setPlainText("No functions found. Use 'Go to address' for a linear listing.")

    # ------------------------------------------------------------------ navigation
    def show_function(self, va: int, remember: bool = True, highlight: int | None = None):
        d = self.dis
        f = d.functions.get(va) or d.function_containing(va)
        if not f:
            return self.show_linear(va, remember)
        if remember and self.cur_func is not None:
            self.history.append(self.cur_func)
        self.cur_func = f.address
        lines, self.line_insn = [], {}
        lines.append(f"; ---------------- {f.name} @ 0x{f.address:x}  ({f.insn_count} instructions, {len(f.blocks)} blocks)")
        callers = d.callers(f.address)
        if callers:
            lines.append("; called from: " + ", ".join(d.functions[c].name for c in callers[:12] if c in d.functions))
        lines.append(f"{f.name}:")
        hl_line = None
        for bva in sorted(f.blocks):
            if bva != f.address:
                lines.append(f"loc_{bva:x}:")
            for ins in f.blocks[bva].insns:
                self.line_insn[len(lines)] = ins
                if highlight is not None and ins.address == highlight:
                    hl_line = len(lines)
                tgt = ""
                if ins.target is not None and ins.target in d.functions and not ins.comment:
                    tgt = f"    ; {d.functions[ins.target].name}"
                mark = "✎" if self.patcher and self.patcher.is_patched(ins.address) else " "
                lines.append(f"{mark}{self._fmt_insn(ins)}"
                             + (f"    ; {ins.comment}" if ins.comment else tgt))
            lines.append("")
        self.asm.setPlainText("\n".join(lines))
        if hl_line is not None:
            self._highlight_line(hl_line)
        self.graph.show_function(f)
        self._auto_decompile(f.address)
        self._show_xrefs(f)
        self.dec_status.setText(f"function {f.name} @ 0x{f.address:x}")
        off = self.bin.va_to_offset(f.address)
        if off is not None:
            self.hex.goto(off, 1)

    def _fmt_insn(self, ins) -> str:
        """Compact listing line: address sized to the image, at most 7 opcode bytes, then the instruction."""
        width = max(8, len(f"{max((sec.end for sec in self.bin.sections), default=0):x}"))
        raw = ins.raw.hex(" ")
        raw = raw if len(ins.raw) <= 7 else ins.raw[:6].hex(" ") + " …"
        return f"{ins.address:0{width}x}  {raw:<21} {ins.mnemonic:<7} {ins.op_str}"

    def show_linear(self, va: int, remember=True):
        if remember and self.cur_func is not None:
            self.history.append(self.cur_func)
        rows = self.dis.linear(va, 300)
        self.line_insn = {}
        lines = [f"; linear listing from 0x{va:x} (not inside a recognised function)"]
        for ins in rows:
            self.line_insn[len(lines)] = ins
            lines.append(f" {self._fmt_insn(ins)}" + (f"    ; {ins.comment}" if ins.comment else ""))
        self.asm.setPlainText("\n".join(lines))
        self.center.setCurrentIndex(0)

    def _highlight_line(self, n):
        cur = QTextCursor(self.asm.document().findBlockByNumber(n))
        self.asm.setTextCursor(cur)
        sel = QTextEdit.ExtraSelection()
        sel.format.setBackground(QColor("#3b3b0f"))
        sel.format.setProperty(QTextCharFormat.FullWidthSelection, True)
        sel.cursor = cur
        self.asm.setExtraSelections([sel])
        self.asm.centerCursor()

    def _show_xrefs(self, f):
        d = self.dis
        self.xrefs.clear()
        self.xinfo.setText(f"<b>{escape(f.name)}</b><br>0x{f.address:x} · {f.size} bytes · {len(f.blocks)} blocks"
                           + (f"<br><span style='color:#f59e0b'>{f.unresolved_jumps} unresolved jump(s)</span>" if f.unresolved_jumps else ""))

        def add(text, kind, va):
            it = QListWidgetItem(text)
            it.setData(Qt.UserRole, (kind, va))
            self.xrefs.addItem(it)
        for c in d.callers(f.address):
            add(f"← called by {d.functions[c].name}", "func", c)
        for c in sorted(f.calls):
            add(f"→ calls {d.functions[c].name if c in d.functions else hex(c)}", "func", c)
        for a in sorted(f.api_calls):
            add(f"⚙ {a}", "api", a)
        for s in sorted(f.string_refs):
            add(f'" {d.strings[s][:70]}', "addr", s)

    def _xref_go(self, item):
        kind, v = item.data(Qt.UserRole)
        if kind == "func":
            self.show_function(v)
        elif kind == "api":
            self._list_refs(v)
        elif kind == "site":
            fn, site = v
            self.show_function(fn, highlight=site)
        else:
            self._list_refs(v)

    def _list_refs(self, key):
        refs = self.dis.xrefs.get(key, [])
        self.xrefs.clear()
        label = key if isinstance(key, str) else f"0x{key:x}"
        self.xinfo.setText(f"<b>References to {escape(label)}</b> ({len(refs)})")
        for site, fn, kind in refs:
            it = QListWidgetItem(f"{kind:<5} 0x{site:x} in {self.dis.functions[fn].name if fn in self.dis.functions else hex(fn)}")
            it.setData(Qt.UserRole, ("site", (fn, site)))
            self.xrefs.addItem(it)

    def _asm_double(self, e):
        QPlainTextEdit.mouseDoubleClickEvent(self.asm, e)
        n = self.asm.cursorForPosition(e.pos()).blockNumber()
        ins = self.line_insn.get(n)
        if not ins:
            return
        for va in (ins.target, ins.ref):
            if va is None:
                continue
            if va in self.dis.functions:
                return self.show_function(va)
            if va in self.dis.strings or va in self.bin.imports:
                return self._list_refs(va if va in self.dis.strings else self.bin.imports[va])
            if self.bin.is_code(va):
                return self.show_function(va, highlight=va)

    def _open_row(self, table):
        r = table.current_row()
        if r:
            self.show_function(int(r["address"], 16))

    def _import_xrefs(self):
        r = self.imports.current_row()
        if r:
            self._list_refs(r["import"])

    def _string_xrefs(self):
        r = self.strings.current_row()
        if r:
            self._list_refs(int(r["address"], 16))

    def goto(self):
        if not self.dis:
            return
        t = self.addr.text().strip()
        for va, f in self.dis.functions.items():
            if f.name == t:
                return self.show_function(va)
        try:
            self.show_function(parse_addr(t), highlight=parse_addr(t))
        except ValueError:
            error(self, f"Not an address or function name: {t}")

    def back(self):
        if self.history:
            self.show_function(self.history.pop(), remember=False)

    # ------------------------------------------------------------------ payloads
    def _payload(self, item):
        if not item:
            return None
        pid = item.data(0, Qt.UserRole)
        return next((p for p in self.payloads if p.id == pid), None)

    def _payload_open(self, item, *_):
        p = self._payload(item)
        if not p:
            return
        if not p.path or not Path(p.path).is_file():
            return error(self, "This payload was only listed (encrypted or truncated) and has no extracted file.")
        self.sample.combo.setCurrentIndex(self.sample.combo.findData(ADHOC))
        self.sample.path.setText(p.path)
        self.analyze(p.path)

    # ------------------------------------------------------------------ patching
    def _insn_at_cursor(self, pos=None):
        cur = self.asm.cursorForPosition(pos) if pos is not None else self.asm.textCursor()
        return self.line_insn.get(cur.blockNumber())

    def _asm_menu(self, pos):
        ins = self._insn_at_cursor(pos)
        menu = self.asm.createStandardContextMenu()
        if ins and self.patcher:
            from dft.re.patch import JCC_PAIRS
            menu.addSeparator()
            hdr = menu.addAction(f"Patch 0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")
            hdr.setEnabled(False)
            menu.addAction("Assemble…", lambda: self.patch_assemble(ins))
            menu.addAction("Edit bytes…", lambda: self.patch_bytes(ins))
            menu.addAction("NOP out instruction", lambda: self._patch(lambda: self.patcher.nop(ins.address), ins.address))
            if ins.mnemonic in JCC_PAIRS:
                menu.addAction(f"Invert jump ({ins.mnemonic} → {JCC_PAIRS[ins.mnemonic]})",
                               lambda: self._patch(lambda: self.patcher.invert_jump(ins.address), ins.address))
                menu.addAction("Make jump unconditional (jmp)",
                               lambda: self._patch(lambda: self.patcher.force_jump(ins.address), ins.address))
            if self.patcher.is_patched(ins.address):
                p = next(p for p in self.patcher.patches if p.va <= ins.address < p.va + len(p.new))
                menu.addAction("Revert patch here", lambda: self._revert(p.va))
        elif ins and not self.patcher:
            menu.addSeparator()
            menu.addAction("Patching is available for x86/x64 files only").setEnabled(False)
        menu.exec(self.asm.viewport().mapToGlobal(pos))

    def _confirm_plan(self, va, new: bytes, title) -> bool:
        from dft.re.patch import PatchError
        try:
            plan = self.patcher.plan(va, new)
        except PatchError as e:
            error(self, str(e))
            return False
        return confirm(self, title, f"At 0x{va:x}\n\nold: {plan['old'].hex(' ')}\nnew: {plan['new'].hex(' ')}\n\n"
                                    f"Overwrites: {'; '.join(plan['overwrites'])}"
                                    + ("\n(remaining bytes filled with NOP)" if len(plan['new']) > len(new) else "") + "\n\nApply?")

    def patch_assemble(self, ins):
        from dft.re.patch import PatchError, available
        ok, why = available()
        if not ok:
            return error(self, why)
        text, ok = QInputDialog.getText(self, "Assemble", f"New instruction(s) at 0x{ins.address:x}  (separate with ;)",
                                        text=f"{ins.mnemonic} {ins.op_str}".strip())
        if not ok or not text.strip():
            return
        try:
            new = self.patcher.assemble(text.strip(), ins.address)
        except PatchError as e:
            return error(self, str(e))
        if self._confirm_plan(ins.address, new, "Assemble"):
            self._patch(lambda: self.patcher.apply(ins.address, new, f"asm: {text.strip()}"), ins.address)

    def patch_bytes(self, ins):
        text, ok = QInputDialog.getText(self, "Edit bytes", f"New bytes at 0x{ins.address:x} (hex)", text=ins.raw.hex(" "))
        if not ok:
            return
        try:
            new = bytes.fromhex(text.replace(" ", ""))
        except ValueError:
            return error(self, "Not valid hex bytes.")
        if new and self._confirm_plan(ins.address, new, "Edit bytes"):
            self._patch(lambda: self.patcher.apply(ins.address, new, "bytes"), ins.address)

    def _patch(self, fn, va):
        from dft.re.patch import PatchError
        try:
            p = fn()
        except PatchError as e:
            return error(self, str(e))
        self.notify(f"Patched 0x{p.va:x}: {p.note}")
        self._after_patch(va)

    def _revert(self, va):
        from dft.re.patch import PatchError
        try:
            self.patcher.revert(va)
        except PatchError as e:
            return error(self, str(e))
        self._after_patch(va)

    def _patch_revert_selected(self):
        r = self.patch_table.current_row()
        if r:
            self._revert(int(r["address"], 16))

    def _patch_goto(self):
        r = self.patch_table.current_row()
        if r and self.dis:
            va = int(r["address"], 16)
            self.show_function(va, highlight=va)

    def _after_patch(self, va):
        """Re-analyse the patched in-memory image so control flow, graph and xrefs follow the patch."""
        self.patch_table.set_rows([p.row() for p in self.patcher.patches])
        b, func = self.bin, self.cur_func

        def work(progress=None, cancelled=None):
            from dft.re.disasm import Disassembler
            return Disassembler(b).analyze(None, cancelled)

        def done(d):
            self.dis = d
            self.funcs.set_rows(d.summary_rows())
            self.cur_func = None
            self.show_function(func if func in d.functions else va, remember=False, highlight=va)
        self.main.run_task(Task("Re-analyse patched code", work), done, quiet=True)

    def save_patched(self):
        if not self.patcher or not self.patcher.patches:
            return error(self, "No patches yet: right-click an instruction in the Disassembly to patch it.")
        src = Path(self.bin.path)
        default = str(Path.home() / f"{src.stem}.patched{src.suffix or '.bin'}")
        dest, _ = QFileDialog.getSaveFileName(self, "Save patched copy", default)
        if not dest:
            return
        from dft.re.patch import PatchError
        try:
            rec = self.patcher.save(dest)
        except (PatchError, OSError) as e:
            return error(self, str(e))
        from dft.database.audit import audit
        audit(self.state.db, "re.patched_copy_saved", {"case": self.state.case_id, "source": rec["source"],
                                                         "source_sha256": rec["source_sha256"], "patched": rec["patched"],
                                                         "patched_sha256": rec["patched_sha256"], "patches": len(rec["patches"])})
        self.notify(f"Patched copy saved: {dest} ({len(rec['patches'])} patch(es)); the original is unchanged")

    def _payload_dynamic(self):
        p = self._payload(self.ptree.currentItem())
        if not p or not p.path:
            return error(self, "Select an extracted payload first.")
        page = self.main.pages.get("Dynamic analysis")
        if page:
            self.main.go("Dynamic analysis")
            page.sample.combo.setCurrentIndex(page.sample.combo.findData(ADHOC))
            page.sample.path.setText(p.path)

    # ------------------------------------------------------------------ Ghidra
    def _ghidra_va(self, va: int) -> int:
        base = int((self.ghidra_meta or {}).get("image_base", 0))
        if self.bin.format == "ELF" and va < base:
            return va + base
        return va

    def _toggle_side(self, on):
        self.side_c.setVisible(on)
        if on and self.cur_func is not None:
            self._auto_decompile(self.cur_func)

    def _set_c(self, text):
        self.side_c.setPlainText(text)
        self.dec.setPlainText(text)

    def _format_c(self, f, meta):
        head = f"// {f['name']} @ 0x{f['entry']:x}   [{meta.get('language', '')}]\n// {f.get('signature', '')}\n"
        if self.patcher and self.patcher.patches:
            head += "// NOTE: decompiled from the ORIGINAL file - your patches are not reflected here\n"
        return head + "\n" + (f.get("c") or f"// decompilation failed: {f.get('error')}")

    def _auto_decompile(self, func_va, force=False):
        if not (self.auto_c.isChecked() or force) or not self.bin:
            return
        from dft.re import ghidra
        if self.ghidra_state in (None, "unavailable") and not ghidra.find_ghidra(self.state.settings()):
            self.ghidra_state = "unavailable"
            return self._set_c("// Ghidra was not found, so no C code can be shown.\n// Install Ghidra and set its folder in "
                               "Settings -> Reverse engineering.")
        if self.ghidra_state == "failed" and not force:
            return
        gva = self._ghidra_va(func_va)
        if gva in self.c_cache:
            return self._set_c(self._format_c(self.c_cache[gva], self.ghidra_meta or {}))
        if self.ghidra_state in (None, "failed"):
            return self._ghidra_analyze()
        if self.ghidra_state == "running":
            return self._set_c("// Ghidra is analysing the whole program (first time for this file only; cached afterwards)...")
        self._set_c(f"// decompiling 0x{func_va:x} ...")
        self._decompile_one(gva)

    def _ghidra_analyze(self):
        from dft.re import ghidra
        settings, path, n = self.state.settings(), self.bin.path, self.dec_n.value() if self.dec_all.isChecked() else 0
        self.ghidra_state = "running"
        self.dec_status.setText("Ghidra: analysing...")
        self._set_c("// Ghidra is analysing the whole program (first time for this file only; cached afterwards)...")
        sha = self.sha

        def work(progress=None, cancelled=None):
            res = ghidra.analyze(path, settings, n, cancelled=cancelled, progress=progress)
            try:                                   # functions decompiled on demand in earlier sessions
                import json
                extra = json.loads((Path(res["project"]) / "decompiled.json").read_text())
                extra = [v for v in (extra.values() if isinstance(extra, dict) else extra) if isinstance(v, dict)]
            except Exception:
                extra = []
            return res, extra

        def done(r):
            if sha != self.sha:
                return
            res, extra = r
            self.ghidra_meta = res["meta"]
            for f in list(res["functions"]) + extra:
                if f.get("c") or f.get("error"):
                    self.c_cache[int(f["entry"])] = f
            self.ghidra_state = "ready"
            self.dec_status.setText(f"Ghidra: {sum(1 for f in self.c_cache.values() if f.get('c'))} functions decompiled"
                                    + (" (cached)" if res["cached"] else ""))
            if self.cur_func is not None:
                self._auto_decompile(self.cur_func, force=True)

        def failed(msg, tb):
            self.ghidra_state = "failed"
            self._set_c(f"// Ghidra analysis failed: {msg}\n// Press 'Decompile current function' to retry.")
        self.main.state.tasks.submit(Task("Ghidra analysis", work), done, failed, quiet=True)

    def _decompile_one(self, gva):
        if gva in self._dec_pending:
            return
        from dft.re import ghidra
        self._dec_pending.add(gva)
        settings, sha = self.state.settings(), self.sha

        def work(progress=None, cancelled=None):
            return ghidra.decompile(sha, [gva], settings, cancelled=cancelled)

        def done(out):
            self._dec_pending.discard(gva)
            if sha != self.sha:
                return
            self.c_cache[gva] = out[0] if out else {"entry": gva, "name": f"0x{gva:x}", "signature": "",
                                                    "error": "Ghidra has no function at this address (it may split or merge functions differently)"}
            if self.cur_func is not None and self._ghidra_va(self.cur_func) == gva:
                self._set_c(self._format_c(self.c_cache[gva], self.ghidra_meta or {}))

        def failed(msg, tb):
            self._dec_pending.discard(gva)
            if self.cur_func is not None and self._ghidra_va(self.cur_func) == gva:
                self._set_c(f"// decompilation failed: {msg}")
        self.main.state.tasks.submit(Task(f"Decompile 0x{gva:x}", work), done, failed, quiet=True)

    def decompile(self):
        if not self.dis or self.cur_func is None:
            return error(self, "Analyse a sample and select a function first.")
        self.center.setCurrentIndex(2)
        self._auto_decompile(self.cur_func, force=True)

    def save_to_case(self):
        try:
            path, ev = self.sample.resolve()
        except ValueError as e:
            return error(self, str(e))
        if not ev:
            return error(self, "Select a case evidence item (not an ad-hoc file) to store the analysis in a case.")
        from dft.analysis.service import AnalysisService
        cid = self.state.case_id
        sub = path if Path(self.sample.path.text() or "").is_file() else None

        def work(progress=None, cancelled=None):
            return AnalysisService(self.state.db, self.state.registry).run(cid, "re.static", ev, sub, {}, progress, cancelled)

        def done(out):
            aid, res = out
            self.state.data_changed.emit("analyses")
            self.notify(f"re.static saved as analysis #{aid}: {res.status}, {len(res.findings)} findings")
        self.main.run_task(Task("re.static (case)", work), done)


# ---------------------------------------------------------------- dynamic analysis
class DynamicWorkspace(Workspace):
    title = "Dynamic analysis"
    subtitle = "Choose per run: emulation (code is interpreted, never executed) or VM sandbox (real execution in a disposable VM)"
    topics = ("evidence", "settings", "analyses")

    def __init__(self, state, main):
        super().__init__(state, main)
        self.vm_ready = None
        lay = vbox(self)
        self.sample = SampleSelector(state)
        lay.addWidget(self.sample)
        mg = QGroupBox("Execution mode")
        ml = QGridLayout(mg)
        self.r_emu = QRadioButton("Emulation  -  safe: CPU emulator with a simulated Windows; nothing runs natively; results may be partial")
        self.r_vm = QRadioButton("VM sandbox  -  real execution inside a disposable, network-isolated Windows VM; reverted after the run")
        self.r_emu.setChecked(True)
        grp = QButtonGroup(self)
        grp.addButton(self.r_emu)
        grp.addButton(self.r_vm)
        self.vm_status = QLabel("VM status not checked yet")
        self.vm_status.setObjectName("Muted")
        self.vm_status.setWordWrap(True)
        chk = QPushButton("Check VM")
        chk.clicked.connect(self.check_vm)
        netb = QPushButton("Create isolated network…")
        netb.clicked.connect(self.create_network)
        ml.addWidget(self.r_emu, 0, 0, 1, 3)
        ml.addWidget(self.r_vm, 1, 0, 1, 3)
        ml.addWidget(self.vm_status, 2, 0)
        ml.addWidget(chk, 2, 1)
        ml.addWidget(netb, 2, 2)
        lay.addWidget(mg)
        og = QGroupBox("Options")
        ol = QHBoxLayout(og)
        self.timeout = QSpinBox()
        self.timeout.setRange(5, 3600)
        self.timeout.setValue(60)
        self.timeout.setSuffix(" s")
        self.api_limit = QSpinBox()
        self.api_limit.setRange(100, 10_000_000)
        self.api_limit.setValue(10000)
        self.exports = QCheckBox("Run DLL exports")
        self.exports.setChecked(True)
        self.sc_arch = QComboBox()
        self.sc_arch.addItems(["PE file", "x86 shellcode", "x64 shellcode"])
        self.args = QLineEdit()
        self.args.setPlaceholderText("command-line arguments (VM)")
        for w in (QLabel("Run time"), self.timeout, QLabel("API limit"), self.api_limit, self.exports, QLabel("Input"), self.sc_arch, self.args):
            ol.addWidget(w)
        lay.addWidget(og)
        run = QPushButton("Run dynamic analysis")
        run.setObjectName("Primary")
        run.clicked.connect(self.run)
        self.r_emu.toggled.connect(self._mode)
        lay.addWidget(run, alignment=Qt.AlignRight)
        self.result = ResultView()
        lay.addWidget(self.result, 1)
        self._mode()

    def refresh(self):
        self.sample.reload()
        self.check_vm(quiet=True)

    def _mode(self, *_):
        emu = self.r_emu.isChecked()
        for w in (self.api_limit, self.exports, self.sc_arch):
            w.setEnabled(emu)
        self.args.setEnabled(not emu)

    def check_vm(self, quiet=False):
        from dft.re.vmsandbox import VMConfig, check_readiness
        cfg = VMConfig.from_settings(self.state.settings())

        def done(r):
            self.vm_ready = r
            if not cfg.domain:
                self.vm_status.setText("VM sandbox not configured: set the VM name and clean snapshot in Settings → VM sandbox.")
            elif r.ready:
                self.vm_status.setText(f"<span style='color:#22c55e'>VM '{escape(cfg.domain)}' ready</span> (snapshot "
                                       f"'{escape(cfg.snapshot)}')")
            else:
                self.vm_status.setText("<span style='color:#ef4444'>VM not ready:</span> " + escape("; ".join(r.reasons()))[:600])
            self.r_vm.setEnabled(r.ready)
            if not r.ready and self.r_vm.isChecked():
                self.r_emu.setChecked(True)
            if not quiet:
                dlg = QDialog(self)
                dlg.setWindowTitle("VM sandbox readiness")
                dl = QVBoxLayout(dlg)
                t = DataTable(r.rows())
                dl.addWidget(t)
                dlg.resize(900, 360)
                dlg.exec()
        self.main.run_task(Task("Check VM sandbox", lambda progress=None, cancelled=None: check_readiness(cfg)), done, quiet=True)

    def create_network(self):
        from dft.re.vmsandbox import isolated_network_xml
        xml = isolated_network_xml()
        if not confirm(self, "Create isolated network",
                       "This defines and starts a libvirt network 'dft-isolated' with no forwarding and no host address, so "
                       "guests on it cannot reach the host, your LAN or the internet:\n\n" + xml +
                       "\nAfterwards attach your analysis VM's network card to 'dft-isolated' (virt-manager → NIC → Network "
                       "source) and take a clean snapshot.\n\nCreate it now?"):
            return
        import subprocess
        uri = self.state.settings().get("vm_libvirt_uri") or "qemu:///system"
        f = Path(tempfile.mkstemp(suffix=".xml")[1])
        f.write_text(xml)
        out = []
        for args in (["net-define", str(f)], ["net-start", "dft-isolated"], ["net-autostart", "dft-isolated"]):
            p = subprocess.run(["virsh", "-c", uri, *args], capture_output=True, text=True)
            out.append(f"virsh {' '.join(args)}: {(p.stdout or p.stderr).strip()}")
        f.unlink(missing_ok=True)
        from dft.database.audit import audit
        audit(self.state.db, "vm.network_created", {"uri": uri, "result": out})
        error(self, "Result:\n" + "\n".join(out)) if any("error" in x.lower() for x in out) else self.notify("Isolated network 'dft-isolated' created")

    def run(self):
        try:
            path, ev = self.sample.resolve()
        except ValueError as e:
            return error(self, str(e))
        mode = "vm" if self.r_vm.isChecked() else "emulation"
        opts = {"mode": mode, "timeout": self.timeout.value(), "api_limit": self.api_limit.value(),
                "run_exports": self.exports.isChecked(),
                "shellcode_arch": {"PE file": "", "x86 shellcode": "x86", "x64 shellcode": "x64"}[self.sc_arch.currentText()],
                "arguments": self.args.text()}
        if mode == "vm":
            s = self.state.settings()
            if not confirm(self, "Execute sample in VM",
                           f"The sample will EXECUTE inside VM '{s.get('vm_domain')}' for {self.timeout.value()} seconds.\n\n"
                           f"The VM is reverted to snapshot '{s.get('vm_snapshot')}' before and after the run, and its network "
                           "isolation was checked. Continue?"):
                return
        if ev:
            from dft.analysis.service import AnalysisService
            cid = self.state.case_id
            sub = path if self.sample.path.text().strip() else None

            def work(progress=None, cancelled=None):
                return AnalysisService(self.state.db, self.state.registry).run(cid, "dynamic.analyze", ev, sub, opts, progress,
                                                                             cancelled, sandbox=(mode == "emulation"))

            def done(out):
                aid, res = out
                self.state.data_changed.emit("analyses")
                self._show(res)
                self.notify(f"dynamic analysis #{aid}: {res.status}")
            self.main.run_task(Task(f"Dynamic analysis ({mode})", work), done)
        else:
            from dft.plugins.base import AnalysisContext
            mod = self.state.registry.get("dynamic.analyze")
            settings = self.state.settings()

            def work2(progress=None, cancelled=None):
                wd = tempfile.mkdtemp(prefix="dft-dynamic-")
                return mod.execute(AnalysisContext(path, opts, wd, {}, progress, cancelled, settings))
            self.main.run_task(Task(f"Dynamic analysis ({mode}, ad-hoc)", work2), self._show)

    def _show(self, res):
        self.result.show_result(res)

    def show_analysis(self, aid):
        from dft.analysis.service import load_result
        res = load_result(self.state.db, aid)
        if res:
            self._show(res)


# ---------------------------------------------------------------- debugger (emulated)
class _Bridge(QObject):
    event = Signal(str, object)


class DebuggerWorkspace(Workspace):
    title = "Debugger (emulated)"
    subtitle = "Step through Windows executables and shellcode inside the emulator: breakpoints, registers, memory - the sample never runs natively"

    def __init__(self, state, main):
        super().__init__(state, main)
        self.dbg = None
        self.bridge = _Bridge()
        self.bridge.event.connect(self._on_event)
        self.api_rows: list[dict] = []
        lay = vbox(self)
        self.sample = SampleSelector(state)
        self.arch = QComboBox()
        self.arch.addItems(["PE file", "x86 shellcode", "x64 shellcode"])
        lay.addLayout(hrow(self.sample, self.arch))
        self.buttons = {}
        row = QHBoxLayout()
        for name, key, fn in (("Start", "Ctrl+F2", self.start), ("Step into", "F7", lambda: self._do("step")),
                              ("Step over", "F8", lambda: self._do("step_over")), ("Continue", "F9", lambda: self._do("cont")),
                              ("Run to address", "F4", self.run_to), ("Stop", "Ctrl+F12", self.stop)):
            b = QPushButton(f"{name} ({key})")
            b.clicked.connect(fn)
            row.addWidget(b)
            self.buttons[name] = b
            sc = QShortcut(QKeySequence(key), self)
            sc.activated.connect(fn)
        self.status = QLabel("Not running")
        self.status.setObjectName("Muted")
        row.addWidget(self.status, 1)
        lay.addLayout(row)
        split = QSplitter()
        # left: breakpoints
        bw = QWidget()
        bl = QVBoxLayout(bw)
        bl.setContentsMargins(0, 0, 0, 0)
        self.bp_edit = QLineEdit()
        self.bp_edit.setPlaceholderText("address (0x401000) or API name (CreateFileW)")
        self.bp_edit.returnPressed.connect(self.add_bp)
        addb = QPushButton("Add breakpoint")
        addb.clicked.connect(self.add_bp)
        self.bps = QListWidget()
        rm = QPushButton("Remove selected")
        rm.clicked.connect(self.remove_bp)
        bl.addWidget(QLabel("<b>Breakpoints</b>"))
        bl.addWidget(self.bp_edit)
        bl.addWidget(addb)
        bl.addWidget(self.bps, 1)
        bl.addWidget(rm)
        split.addWidget(bw)
        # centre: disassembly + memory
        cw = QSplitter(Qt.Vertical)
        self.asm = QPlainTextEdit()
        self.asm.setReadOnly(True)
        self.asm.setFont(mono())
        self.asm.setLineWrapMode(QPlainTextEdit.NoWrap)
        AsmHighlighter(self.asm.document(), state.settings().get("theme", "dark"))
        cw.addWidget(self.asm)
        mw = QWidget()
        ml = QVBoxLayout(mw)
        ml.setContentsMargins(0, 0, 0, 0)
        self.mem_addr = QLineEdit()
        self.mem_addr.setPlaceholderText("memory address (or register name, e.g. esp)")
        self.mem_addr.returnPressed.connect(self.read_mem)
        rd = QPushButton("Read")
        rd.clicked.connect(self.read_mem)
        self.patch = QLineEdit()
        self.patch.setPlaceholderText("hex bytes to write at this address, e.g. 90 90")
        wr = QPushButton("Patch")
        wr.clicked.connect(self.write_mem)
        ml.addLayout(hrow(self.mem_addr, rd, self.patch, wr))
        self.mem = QPlainTextEdit()
        self.mem.setReadOnly(True)
        self.mem.setFont(mono())
        ml.addWidget(self.mem)
        cw.addWidget(mw)
        split.addWidget(cw)
        # right: registers + api log + memory map
        rt = QTabWidget()
        self.regs = QTableWidget(0, 2)
        self.regs.setHorizontalHeaderLabels(["Register", "Value"])
        self.regs.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.regs.setFont(mono())
        self.regs.itemChanged.connect(self._reg_edit)
        self.apilog = DataTable(columns=["n", "api", "args", "return", "instruction"])
        self.maps = DataTable(columns=["base", "size", "tag"])
        rt.addTab(self.regs, "Registers")
        rt.addTab(self.apilog, "API calls")
        rt.addTab(self.maps, "Memory map")
        split.addWidget(rt)
        split.setSizes([250, 760, 420])
        lay.addWidget(split, 1)
        self._buttons()
        self._api_timer = QTimer(self)
        self._api_timer.timeout.connect(self._flush_api)
        self._api_timer.start(500)

    def refresh(self):
        self.sample.reload()

    def _buttons(self):
        st = self.dbg.state if self.dbg else "idle"
        paused = st == "paused"
        self.buttons["Start"].setEnabled(st in ("idle", "finished"))
        for n in ("Step into", "Step over", "Continue", "Run to address"):
            self.buttons[n].setEnabled(paused)
        self.buttons["Stop"].setEnabled(st in ("paused", "running"))

    def start(self):
        if self.dbg and self.dbg.state in ("paused", "running"):
            return
        try:
            path, _ = self.sample.resolve()
        except ValueError as e:
            return error(self, str(e))
        from dft.re.emudbg import EmuDebugger
        arch = {"PE file": None, "x86 shellcode": "x86", "x64 shellcode": "x64"}[self.arch.currentText()]
        try:
            self.dbg = EmuDebugger(path, arch, on_event=lambda k, d: self.bridge.event.emit(k, d))
        except RuntimeError as e:
            return error(self, str(e))
        for i in range(self.bps.count()):
            kind, v = self.bps.item(i).data(Qt.UserRole)
            (self.dbg.breakpoints.add(v) if kind == "addr" else self.dbg.api_breaks.add(v))
        self.api_rows = []
        self.apilog.set_rows([])
        from dft.database.audit import audit
        audit(self.state.db, "debugger.started", {"path": path, "engine": "speakeasy emulator", "case": self.state.case_id})
        self.dbg.start()
        self.status.setText("Starting emulator…")
        self._buttons()

    def _do(self, what):
        if not self.dbg or self.dbg.state != "paused":
            return
        try:
            getattr(self.dbg, what)()
        except RuntimeError as e:
            return error(self, str(e))
        self.status.setText("Running…")
        self._buttons()

    def run_to(self):
        if not self.dbg or self.dbg.state != "paused":
            return
        t, ok = QInputDialog.getText(self, "Run to address", "Address:")
        if ok and t:
            try:
                self.dbg.run_to(parse_addr(t))
            except ValueError:
                return error(self, "Invalid address")
            self._buttons()

    def stop(self):
        if self.dbg:
            self.dbg.stop()
            self._buttons()

    def add_bp(self):
        t = self.bp_edit.text().strip()
        if not t:
            return
        try:
            v, kind, label = parse_addr(t), "addr", None
            label = f"0x{v:x}"
        except ValueError:
            v, kind, label = t.split("!")[-1].split(".")[-1].lower(), "api", f"API {t}"
        it = QListWidgetItem(label)
        it.setData(Qt.UserRole, (kind, v))
        self.bps.addItem(it)
        if self.dbg:
            (self.dbg.breakpoints.add(v) if kind == "addr" else self.dbg.api_breaks.add(v))
        self.bp_edit.clear()

    def remove_bp(self):
        it = self.bps.currentItem()
        if not it:
            return
        kind, v = it.data(Qt.UserRole)
        if self.dbg:
            (self.dbg.breakpoints.discard(v) if kind == "addr" else self.dbg.api_breaks.discard(v))
        self.bps.takeItem(self.bps.row(it))

    def _on_event(self, kind, data):
        if kind == "api":
            self.api_rows.append({**data, "args": ", ".join(data.get("args") or [])})
        elif kind == "paused":
            self._paused(data)
        elif kind == "finished":
            self._flush_api()
            self.status.setText(f"Finished after {data['instructions']:,} instructions, {data['api_calls']} API calls"
                                + (f" - {data['error']}" if data.get("error") else ""))
            self._buttons()

    def _flush_api(self):
        if self.api_rows and len(self.api_rows) != self.apilog.model.rowCount():
            self.apilog.set_rows(list(self.api_rows))

    def _paused(self, info):
        d = self.dbg
        self._buttons()
        why = f"API {info.api}({', '.join(info.api_args[:6])})" if info.reason == "api" else info.reason
        self.status.setText(f"Paused at 0x{info.pc:x} - {why} - {info.instruction_count:,} instructions executed")
        try:
            regs = d.registers()
            maps = d.memory_map()
            show_at, note = info.pc, ""
            if info.reason == "api":           # paused inside the emulated API: show the caller around the return address
                sp = regs.get("rsp", regs.get("esp"))
                ret = int.from_bytes(d.read(sp, d.ptr_size), "little")
                show_at, note = max(0, ret - 6), f"; paused in {info.api} - showing caller, returns to 0x{ret:x}"
            ins = d.disassemble(show_at, 40)
        except Exception as e:
            self.status.setText(self.status.text() + f" (state unavailable: {e})")
            return
        lines = [note] if note else []
        for i in ins:
            mark = "►" if i["address"] == info.pc else ("◄" if note and i["address"] == show_at + 6 else " ")
            bp = "●" if i["address"] in d.breakpoints else " "
            sym = f"    ; {i['symbol']}" if i.get("symbol") else ""
            lines.append(f"{bp}{mark} {i['address']:016x}  {i['bytes'][:29]:<30}{i['mnemonic']:<8} {i['op_str']}{sym}")
        self.asm.setPlainText("\n".join(lines))
        cur = QTextCursor(self.asm.document().findBlockByNumber(1 if note else 0))
        sel = QTextEdit.ExtraSelection()
        sel.format.setBackground(QColor("#1e3a5f"))
        sel.format.setProperty(QTextCharFormat.FullWidthSelection, True)
        sel.cursor = cur
        self.asm.setExtraSelections([sel])
        self.regs.blockSignals(True)
        self.regs.setRowCount(len(regs))
        for r, (k, v) in enumerate(regs.items()):
            a = QTableWidgetItem(k)
            a.setFlags(Qt.ItemIsEnabled)
            self.regs.setItem(r, 0, a)
            self.regs.setItem(r, 1, QTableWidgetItem(f"0x{v:0{d.ptr_size * 2}x}"))
        self.regs.blockSignals(False)
        self.maps.set_rows([{"base": f"0x{m['base']:x}", "size": m["size"], "tag": m["tag"]} for m in maps])
        self._flush_api()
        if self.mem_addr.text().strip():
            self.read_mem()

    def _reg_edit(self, item):
        if item.column() != 1 or not self.dbg or self.dbg.state != "paused":
            return
        name = self.regs.item(item.row(), 0).text()
        try:
            self.dbg.set_register(name, parse_addr(item.text()))
            self.status.setText(f"{name} set to {item.text()}")
        except Exception as e:
            error(self, f"Cannot set {name}: {e}")

    def _mem_target(self) -> int:
        t = self.mem_addr.text().strip()
        if self.dbg and self.dbg.state == "paused" and re.fullmatch(r"[a-z]{2,3}\d{0,2}", t.lower() or "-"):
            regs = self.dbg.registers()
            if t.lower() in regs:
                return regs[t.lower()]
        return parse_addr(t)

    def read_mem(self):
        if not self.dbg or self.dbg.state != "paused":
            return
        try:
            a = self._mem_target()
            data = self.dbg.read(a, 256)
        except Exception as e:
            return self.mem.setPlainText(f"cannot read: {e}")
        self.mem.setPlainText("\n".join(f"{a + i:016x}  {data[i:i + 16].hex(' '):<48}  "
                                        + "".join(chr(c) if 32 <= c < 127 else "." for c in data[i:i + 16])
                                        for i in range(0, len(data), 16)))

    def write_mem(self):
        if not self.dbg or self.dbg.state != "paused":
            return
        try:
            a = self._mem_target()
            data = bytes.fromhex(self.patch.text().replace(" ", ""))
            self.dbg.write(a, data)
        except Exception as e:
            return error(self, f"Patch failed: {e}")
        self.notify(f"Wrote {len(data)} byte(s) at 0x{a:x} (emulator memory only - the file is unchanged)")
        self.read_mem()


# ---------------------------------------------------------------- memory scanner
class MemoryScannerWorkspace(Workspace):
    title = "Memory scanner"
    subtitle = "Cheat-Engine-style value scanning and editing of live processes you own - never attach to malware running on this host"
    FIRST = ["exact", "between", "bigger", "smaller", "unknown"]
    NEXT = ["exact", "changed", "unchanged", "increased", "decreased", "increased_by", "decreased_by", "between"]

    def __init__(self, state, main):
        super().__init__(state, main)
        self.proc = None
        self.scanner = None
        self.children = []
        lay = vbox(self)
        from dft.re.memscan import access_hint
        self.hint = QLabel(access_hint())
        self.hint.setObjectName("Muted")
        self.hint.setWordWrap(True)
        lay.addWidget(self.hint)
        split = QSplitter()
        # process list
        pw = QWidget()
        pl = QVBoxLayout(pw)
        pl.setContentsMargins(0, 0, 0, 0)
        self.procs = DataTable(columns=["pid", "name", "user_owned", "cmdline"], title="Processes")
        self.procs.view.doubleClicked.connect(lambda *_: self.attach())
        rf = QPushButton("Refresh")
        rf.clicked.connect(self.refresh)
        stb = QPushButton("Start program…")
        stb.clicked.connect(self.start_program)
        at = QPushButton("Attach")
        at.setObjectName("Primary")
        at.clicked.connect(self.attach)
        pl.addWidget(self.procs, 1)
        pl.addLayout(hrow(rf, stb, at))
        split.addWidget(pw)
        # scanner
        sw = QWidget()
        sl = QVBoxLayout(sw)
        sl.setContentsMargins(0, 0, 0, 0)
        self.attached = QLabel("<b>Not attached</b>")
        sl.addWidget(self.attached)
        f = QFormLayout()
        from dft.re.memscan import TEXT_TYPES, TYPES
        self.vtype = QComboBox()
        self.vtype.addItems(list(TYPES) + list(TEXT_TYPES))
        self.vtype.setCurrentText("int32")
        self.mode = QComboBox()
        self.mode.addItems(self.FIRST)
        self.v1 = QLineEdit()
        self.v2 = QLineEdit()
        self.v2.setPlaceholderText("upper bound (between)")
        self.writable = QCheckBox("Writable memory only")
        self.writable.setChecked(True)
        self.aligned = QCheckBox("Aligned (faster)")
        self.aligned.setChecked(True)
        self.region = QLineEdit()
        self.region.setPlaceholderText("only regions whose mapping contains… (e.g. [heap])")
        f.addRow("Value type", self.vtype)
        f.addRow("Scan type", self.mode)
        f.addRow("Value", self.v1)
        f.addRow("", self.v2)
        f.addRow("", hrow(self.writable, self.aligned))
        f.addRow("Regions", self.region)
        sl.addLayout(f)
        self.first_btn = QPushButton("First scan")
        self.first_btn.setObjectName("Primary")
        self.first_btn.clicked.connect(self.first_scan)
        self.next_btn = QPushButton("Next scan")
        self.next_btn.clicked.connect(self.next_scan)
        self.new_btn = QPushButton("New scan")
        self.new_btn.clicked.connect(self.new_scan)
        self.count = QLabel("")
        sl.addLayout(hrow(self.first_btn, self.next_btn, self.new_btn, 1, self.count))
        self.results = DataTable(columns=["address", "value", "previous"])
        self.results.view.doubleClicked.connect(lambda *_: self.add_address())
        sl.addWidget(self.results, 1)
        addb = QPushButton("Add selected to address list")
        addb.clicked.connect(self.add_address)
        sl.addWidget(addb, alignment=Qt.AlignRight)
        split.addWidget(sw)
        # address list + hex
        aw = QWidget()
        al = QVBoxLayout(aw)
        al.setContentsMargins(0, 0, 0, 0)
        al.addWidget(QLabel("<b>Address list</b> (edit Value to write; tick Freeze to hold a value)"))
        self.alist = QTableWidget(0, 5)
        self.alist.setHorizontalHeaderLabels(["Freeze", "Description", "Address", "Type", "Value"])
        self.alist.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.alist.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.alist.itemChanged.connect(self._alist_edit)
        al.addWidget(self.alist, 2)
        self.hex_addr = QLineEdit()
        self.hex_addr.setPlaceholderText("address for hex view")
        self.hex_addr.returnPressed.connect(self.hexview)
        hv = QPushButton("View")
        hv.clicked.connect(self.hexview)
        al.addLayout(hrow(self.hex_addr, hv))
        self.hex = QPlainTextEdit()
        self.hex.setReadOnly(True)
        self.hex.setFont(mono())
        al.addWidget(self.hex, 1)
        split.addWidget(aw)
        split.setSizes([380, 520, 520])
        lay.addWidget(split, 1)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(700)
        self.freeze_timer = QTimer(self)
        self.freeze_timer.timeout.connect(self._freeze)
        self.freeze_timer.start(100)
        self._update_buttons()

    def refresh(self):
        from dft.re.memscan import list_processes
        self.procs.set_rows(list_processes())

    def start_program(self):
        t, ok = QInputDialog.getText(self, "Start program",
                                     "Command line of a TRUSTED program to start as a child of DFT\n"
                                     "(it runs natively on this computer - never start malware here):")
        if not ok or not t.strip():
            return
        import shlex
        from dft.re.memscan import start_program
        try:
            p = start_program(shlex.split(t))
        except OSError as e:
            return error(self, str(e))
        self.children.append(p)
        from dft.database.audit import audit
        audit(self.state.db, "memscan.program_started", {"argv": t, "pid": p.pid})
        self.notify(f"Started PID {p.pid}")
        QTimer.singleShot(400, lambda: (self.refresh(), self._attach_pid(p.pid)))

    def attach(self):
        r = self.procs.current_row()
        if r:
            self._attach_pid(int(r["pid"]))

    def _attach_pid(self, pid):
        from dft.re.memscan import open_process
        try:
            proc = open_process(pid)
            proc.regions()
        except Exception as e:
            return error(self, str(e))
        if self.proc:
            self.proc.close()
        self.proc, self.scanner = proc, None
        name = next((r["name"] for r in self.procs.model.rows if int(r["pid"]) == pid), "")
        self.attached.setText(f"<b>Attached to PID {pid}</b> {escape(name)}")
        from dft.database.audit import audit
        audit(self.state.db, "memscan.attached", {"pid": pid, "name": name})
        self.new_scan()

    def _update_buttons(self):
        has = self.scanner is not None and self.scanner.scans > 0
        self.next_btn.setEnabled(has)
        self.first_btn.setEnabled(self.proc is not None and not has)
        self.vtype.setEnabled(not has)
        self.mode.clear()
        self.mode.addItems(self.NEXT if has else self.FIRST)

    def new_scan(self):
        self.scanner = None
        self.results.set_rows([])
        self.count.setText("")
        self._update_buttons()

    def _values(self):
        return (self.v1.text().strip() or None), (self.v2.text().strip() or None)

    def first_scan(self):
        if not self.proc:
            return error(self, "Attach to a process first.")
        from dft.re.memscan import Scanner
        mode = self.mode.currentText()
        v1, v2 = self._values()
        if mode != "unknown" and v1 is None:
            return error(self, "Enter a value.")
        sc = Scanner(self.proc, self.vtype.currentText(), self.writable.isChecked(), self.aligned.isChecked(), self.region.text().strip())

        def work(progress=None, cancelled=None):
            sc.progress, sc.cancelled = progress, cancelled
            return sc.first_scan(mode, self._num(v1), self._num(v2))

        def done(n):
            self.scanner = sc
            self.count.setText(f"{n:,} result(s)" if mode != "unknown" else f"{n:,} values snapshotted - change something, then Next scan")
            self._update_buttons()
            self._tick()
        self.main.run_task(Task("Memory first scan", work), done)

    def next_scan(self):
        if not self.scanner:
            return
        mode = self.mode.currentText()
        v1, v2 = self._values()
        if mode in ("exact", "increased_by", "decreased_by", "between") and v1 is None:
            return error(self, "Enter a value.")
        sc = self.scanner

        def work(progress=None, cancelled=None):
            sc.progress, sc.cancelled = progress, cancelled
            return sc.next_scan(mode, self._num(v1), self._num(v2))

        def done(n):
            self.count.setText(f"{n:,} result(s)")
            self._tick()
        self.main.run_task(Task("Memory next scan", work), done)

    def _num(self, v):
        if v is None or self.vtype.currentText() in ("string", "utf16", "bytes"):
            return v
        try:
            return float(v) if any(c in v for c in ".eE") and not v.lower().startswith("0x") else int(v, 0)
        except ValueError:
            return float(v)

    def _tick(self):
        if not self.isVisible() or not self.scanner or self.scanner.snapshot is not None:
            return
        try:
            rows = self.scanner.results(500)
        except Exception:
            return
        self.results.set_rows([{"address": f"0x{r['address']:x}", "value": r["value"], "previous": r.get("previous", "")} for r in rows])
        for i in range(self.alist.rowCount()):
            frozen = self.alist.item(i, 0).checkState() == Qt.Checked
            if not frozen and self.proc:
                self._refresh_row(i)

    def _refresh_row(self, i):
        from dft.re.memscan import decode
        a = parse_addr(self.alist.item(i, 2).text())
        t = self.alist.item(i, 3).text()
        from dft.re.memscan import TYPES
        n = __import__("numpy").dtype(TYPES[t]).itemsize if t in TYPES else 32
        data = self.proc.read(a, n)
        self.alist.blockSignals(True)
        self.alist.item(i, 4).setText(str(decode(t, data)) if data else "??")
        self.alist.blockSignals(False)

    def add_address(self):
        r = self.results.current_row()
        if not r:
            return
        self.alist.blockSignals(True)
        i = self.alist.rowCount()
        self.alist.insertRow(i)
        fz = QTableWidgetItem()
        fz.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
        fz.setCheckState(Qt.Unchecked)
        self.alist.setItem(i, 0, fz)
        self.alist.setItem(i, 1, QTableWidgetItem("No description"))
        for c, v in ((2, r["address"]), (3, self.scanner.vtype)):
            it = QTableWidgetItem(v)
            it.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable)
            self.alist.setItem(i, c, it)
        self.alist.setItem(i, 4, QTableWidgetItem(str(r["value"])))
        self.alist.blockSignals(False)
        self.hex_addr.setText(r["address"])
        self.hexview()

    def _alist_edit(self, item):
        if item.column() != 4 or not self.proc:
            return
        from dft.re.memscan import encode
        a = parse_addr(self.alist.item(item.row(), 2).text())
        t = self.alist.item(item.row(), 3).text()
        try:
            val = self._num(item.text()) if t not in ("string", "utf16", "bytes") else item.text()
            self.proc.write(a, encode(t, val))
            from dft.database.audit import audit
            audit(self.state.db, "memscan.write", {"pid": self.proc.pid, "address": hex(a), "type": t, "value": str(val)})
        except Exception as e:
            error(self, f"Write failed: {e}")

    def _freeze(self):
        if not self.proc:
            return
        from dft.re.memscan import encode
        for i in range(self.alist.rowCount()):
            if self.alist.item(i, 0).checkState() == Qt.Checked:
                t = self.alist.item(i, 3).text()
                try:
                    v = self.alist.item(i, 4).text()
                    self.proc.write(parse_addr(self.alist.item(i, 2).text()),
                                    encode(t, self._num(v) if t not in ("string", "utf16", "bytes") else v))
                except Exception:
                    self.alist.item(i, 0).setCheckState(Qt.Unchecked)

    def hexview(self):
        if not self.proc:
            return
        from dft.re.memscan import hexdump
        try:
            rows = hexdump(self.proc, parse_addr(self.hex_addr.text()), 512)
        except ValueError:
            return
        self.hex.setPlainText("\n".join(f"{r['address']:016x}  {r['hex']:<48}  {r['ascii']}" for r in rows) or "(unreadable)")

    def closeEvent(self, e):
        for p in self.children:
            if p.poll() is None:
                p.terminate()
        super().closeEvent(e)
