"""Memory editor: value scanning, cheat tables, pointer scans, 'find what writes', memory viewer, hotkeys.

Works on processes the user owns. Under Linux ptrace_scope=1 only processes started from DFT (and
their children, e.g. a game started with wine) can be opened; the page explains how to change that.
Never use 'Start program' for malware: it runs natively on this computer.
"""
from __future__ import annotations

import os
import re
import shlex
from html import escape
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QBrush, QColor, QKeySequence, QShortcut
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout,
                               QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QInputDialog, QKeySequenceEdit, QLabel, QLineEdit,
                               QMenu, QPlainTextEdit, QPushButton, QSpinBox, QSplitter, QTableWidget, QTableWidgetItem,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from dft.gui.widgets import DataTable, confirm, error, hline
from dft.gui.workers import Task
from dft.gui.workspaces.base import Workspace, vbox
from dft.gui.workspaces.reverse import AsmHighlighter, hrow, mono

VALUE_TYPES = ["int8", "uint8", "int16", "uint16", "int32", "uint32", "int64", "uint64", "float", "double", "string", "utf16", "bytes"]
FIRST_MODES = [("Exact value", "exact"), ("Bigger than…", "bigger"), ("Smaller than…", "smaller"), ("Value between…", "between"),
               ("Unknown initial value", "unknown")]
NEXT_MODES = [("Exact value", "exact"), ("Bigger than…", "bigger"), ("Smaller than…", "smaller"), ("Value between…", "between"),
              ("Increased value", "increased"), ("Increased value by…", "increased_by"), ("Decreased value", "decreased"),
              ("Decreased value by…", "decreased_by"), ("Changed value", "changed"), ("Unchanged value", "unchanged")]
FREEZE_LABELS = {"set": "Freeze", "allow_increase": "Freeze, allow increase", "allow_decrease": "Freeze, allow decrease"}
ACTION_LABELS = {"toggle": "Toggle freeze / enable", "activate": "Activate", "deactivate": "Deactivate", "set": "Set value to",
                 "increase": "Increase value by", "decrease": "Decrease value by"}
TABLE_FILTER = "DFT cheat tables (*.dftct);;Cheat Engine tables (*.CT *.ct);;All files (*)"


def _audit(state, action, details):
    try:
        from dft.database.audit import audit
        audit(state.db, action, details)
    except Exception:
        pass


# ======================================================================== dialogs
class ProcessDialog(QDialog):
    def __init__(self, parent, page):
        super().__init__(parent)
        self.page = page
        self.setWindowTitle("Select a process")
        self.resize(900, 560)
        lay = QVBoxLayout(self)
        from dft.re.memscan import access_hint
        hint = QLabel(access_hint())
        hint.setWordWrap(True)
        hint.setObjectName("Muted")
        lay.addWidget(hint)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("filter by name or command line")
        self.filter.textChanged.connect(self.reload)
        self.mine = QCheckBox("Only my processes")
        self.mine.setChecked(True)
        self.mine.toggled.connect(self.reload)
        lay.addLayout(hrow(self.filter, self.mine))
        self.table = DataTable(columns=["pid", "name", "access", "cmdline"])
        self.table.view.doubleClicked.connect(lambda *_: self.accept())
        lay.addWidget(self.table, 1)
        start = QPushButton("Start program…")
        start.setToolTip("Start a program as a child of DFT, so its memory can be opened even with ptrace_scope=1 "
                         "(e.g. 'wine game.exe'). It runs natively: never start malware this way.")
        start.clicked.connect(self.start_program)
        bb = QDialogButtonBox(QDialogButtonBox.Open | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addLayout(hrow(start, None, bb))
        self.pid = None
        self.reload()

    def reload(self, *_):
        from dft.re.memscan import list_processes
        f = self.filter.text().lower().strip()
        rows = []
        mine = os.getpid()
        for p in list_processes():
            if self.mine.isChecked() and not p["user_owned"]:
                continue
            if f and f not in p["name"].lower() and f not in p["cmdline"].lower():
                continue
            ok = os.access(f"/proc/{p['pid']}/mem", os.R_OK) if os.name != "nt" else True
            rows.append({"pid": p["pid"], "name": p["name"], "access": "child of DFT" if self._descendant(p["pid"], mine) else
                         ("readable" if ok else "?"), "cmdline": p["cmdline"]})
        rows.sort(key=lambda r: (r["access"] != "child of DFT", -r["pid"]))
        self.table.set_rows(rows)

    @staticmethod
    def _descendant(pid, ancestor):
        try:
            for _ in range(64):
                pid = int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[1])
                if pid == ancestor:
                    return True
                if pid <= 1:
                    return False
        except (OSError, ValueError, IndexError):
            return False
        return False

    def start_program(self):
        t, ok = QInputDialog.getText(self, "Start program", "Command line of a TRUSTED program, e.g.\n"
                                     "   /path/to/game\n   wine \"C:/Games/game.exe\"\nIt runs natively on this computer: never start malware here.")
        if not ok or not t.strip():
            return
        from dft.re.memscan import start_program
        try:
            argv = shlex.split(t)
            p = start_program(argv)
        except (OSError, ValueError) as e:
            return error(self, str(e))
        self.page.children_procs.append(p)
        self.page.last_argv = argv
        _audit(self.page.state, "memedit.program_started", {"argv": t, "pid": p.pid})
        self.pid = p.pid
        QTimer.singleShot(600, self.accept)

    def accept(self):
        if self.pid is None:
            r = self.table.current_row()
            if not r:
                return
            self.pid = int(r["pid"])
        super().accept()


class EntryDialog(QDialog):
    """Add / change an address or pointer entry."""

    def __init__(self, parent, page, entry=None, address="", vtype="int32"):
        super().__init__(parent)
        from dft.re.cheat import Entry
        self.page = page
        self.entry = entry or Entry(address=address, vtype=vtype)
        e = self.entry
        self.setWindowTitle("Change address" if entry else "Add address")
        self.resize(520, 420)
        f = QFormLayout(self)
        self.desc = QLineEdit(e.description if entry else "No description")
        self.addr = QLineEdit(e.address)
        self.addr.setPlaceholderText('e.g. 7FF61A2B0010, game.exe+1A2B0, [game.exe+10]+8')
        self.ptr = QCheckBox("Pointer")
        self.ptr.setChecked(e.kind == "pointer")
        self.offs = QPlainTextEdit("\n".join(e.offsets))
        self.offs.setPlaceholderText("one hex offset per line, first applied first\n(after reading the base address)")
        self.offs.setFixedHeight(90)
        self.type = QComboBox()
        self.type.addItems(VALUE_TYPES)
        self.type.setCurrentText(e.vtype)
        self.length = QSpinBox()
        self.length.setRange(1, 4096)
        self.length.setValue(e.length)
        self.hex = QCheckBox("Show as hexadecimal")
        self.hex.setChecked(e.show_hex)
        self.resolved = QLabel()
        self.resolved.setObjectName("Muted")
        f.addRow("Description", self.desc)
        f.addRow("Address", self.addr)
        f.addRow("", self.ptr)
        f.addRow("Offsets", self.offs)
        f.addRow("Type", self.type)
        f.addRow("Length (text / bytes)", self.length)
        f.addRow("", self.hex)
        f.addRow("Resolves to", self.resolved)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)
        for w in (self.addr, self.desc):
            w.textChanged.connect(self._preview)
        self.offs.textChanged.connect(self._preview)
        self.ptr.toggled.connect(self._preview)
        self.type.currentTextChanged.connect(self._preview)
        self._preview()

    def _apply(self, e):
        e.description = self.desc.text().strip() or "No description"
        e.address = self.addr.text().strip()
        e.offsets = [o.strip().removeprefix("0x").removeprefix("0X") for o in self.offs.toPlainText().split() if o.strip()]
        e.kind = "pointer" if self.ptr.isChecked() and e.offsets else "address"
        e.vtype = self.type.currentText()
        e.length = self.length.value()
        e.show_hex = self.hex.isChecked()

    def _preview(self, *_):
        self.offs.setEnabled(self.ptr.isChecked())
        self.length.setEnabled(self.type.currentText() in ("string", "utf16", "bytes"))
        eng = self.page.engine
        if not eng:
            self.resolved.setText("(no process attached)")
            return
        from copy import deepcopy
        tmp = deepcopy(self.entry)
        self._apply(tmp)
        a = eng.address(tmp)
        if a is None:
            self.resolved.setText(f"<span style='color:#ef4444'>{escape(eng.errors.get(tmp.id, 'cannot resolve'))}</span>")
        else:
            self.resolved.setText(f"{a:X}  =  {escape(eng.format(tmp, eng.read(tmp)))}")

    def accept(self):
        if not self.addr.text().strip():
            return error(self, "Enter an address.")
        self._apply(self.entry)
        super().accept()


class HotkeyDialog(QDialog):
    def __init__(self, parent, entry):
        super().__init__(parent)
        from copy import deepcopy
        self.entry = entry
        self.hotkeys = deepcopy(entry.hotkeys)
        self.setWindowTitle(f"Hotkeys - {entry.description}")
        self.resize(640, 360)
        lay = QVBoxLayout(self)
        self.list = QTableWidget(0, 4)
        self.list.setHorizontalHeaderLabels(["Keys", "Action", "Value", "Description"])
        self.list.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.list.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.list.setEditTriggers(QAbstractItemView.NoEditTriggers)
        lay.addWidget(self.list, 1)
        g = QGroupBox("New hotkey")
        gl = QGridLayout(g)
        self.keys = QKeySequenceEdit()
        self.keys.setMaximumSequenceLength(1)
        self.action = QComboBox()
        for k, v in ACTION_LABELS.items():
            self.action.addItem(v, k)
        self.value = QLineEdit()
        self.value.setPlaceholderText("value (for set / increase / decrease)")
        self.desc = QLineEdit()
        self.desc.setPlaceholderText("optional description")
        add = QPushButton("Add")
        add.clicked.connect(self.add)
        gl.addWidget(QLabel("Press keys:"), 0, 0)
        gl.addWidget(self.keys, 0, 1)
        gl.addWidget(self.action, 0, 2)
        gl.addWidget(self.value, 1, 1)
        gl.addWidget(self.desc, 1, 2)
        gl.addWidget(add, 1, 3)
        lay.addWidget(g)
        rm = QPushButton("Remove selected")
        rm.clicked.connect(self.remove)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        lay.addLayout(hrow(rm, None, bb))
        self._fill()

    def _fill(self):
        self.list.setRowCount(len(self.hotkeys))
        for i, h in enumerate(self.hotkeys):
            for c, v in enumerate((h.keys, ACTION_LABELS.get(h.action, h.action), h.value, h.description)):
                self.list.setItem(i, c, QTableWidgetItem(v))

    def add(self):
        from dft.re.cheat import Hotkey
        ks = self.keys.keySequence().toString(QKeySequence.PortableText)
        if not ks:
            return error(self, "Click the key field and press the key combination first.")
        act = self.action.currentData()
        if act in ("set", "increase", "decrease") and not self.value.text().strip():
            return error(self, "This action needs a value.")
        self.hotkeys.append(Hotkey(ks, act, self.value.text().strip(), self.desc.text().strip()))
        self.keys.clear()
        self._fill()

    def remove(self):
        r = self.list.currentRow()
        if r >= 0:
            del self.hotkeys[r]
            self._fill()

    def accept(self):
        self.entry.hotkeys = self.hotkeys
        super().accept()


class MemoryViewer(QDialog):
    """Disassembly + editable hex of process memory."""

    def __init__(self, page, address: int = 0):
        super().__init__(page)
        self.page = page
        self.setWindowTitle("Memory viewer")
        self.resize(1100, 780)
        self.setAttribute(Qt.WA_DeleteOnClose)
        lay = QVBoxLayout(self)
        self.addr = QLineEdit(f"{address:X}")
        self.addr.setPlaceholderText("address or expression (game.exe+1234, [rsp]...)")
        self.addr.returnPressed.connect(self.refresh)
        go = QPushButton("Go")
        go.clicked.connect(self.refresh)
        self.auto = QCheckBox("Live update")
        self.auto.setChecked(True)
        self.info = QLabel()
        self.info.setObjectName("Muted")
        lay.addLayout(hrow(QLabel("Address"), self.addr, go, self.auto, 1, self.info))
        split = QSplitter(Qt.Vertical)
        self.asm = QPlainTextEdit()
        self.asm.setReadOnly(True)
        self.asm.setFont(mono())
        self.asm.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.asm.setContextMenuPolicy(Qt.CustomContextMenu)
        self.asm.customContextMenuRequested.connect(self._asm_menu)
        AsmHighlighter(self.asm.document(), page.state.settings().get("theme", "terminal"))
        split.addWidget(self.asm)
        self.hex = QTableWidget(16, 17)
        self.hex.setFont(mono())
        self.hex.setHorizontalHeaderLabels([f"{i:X}" for i in range(16)] + ["ASCII"])
        self.hex.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.hex.horizontalHeader().setSectionResizeMode(16, QHeaderView.Stretch)
        self.hex.itemChanged.connect(self._hex_edit)
        split.addWidget(self.hex)
        split.setSizes([430, 330])
        lay.addWidget(split, 1)
        self.base = address
        self.lines: dict[int, tuple] = {}
        self.timer = QTimer(self)
        self.timer.timeout.connect(lambda: self.auto.isChecked() and self._hex())
        self.timer.start(500)
        self.refresh()

    def _resolve(self):
        from dft.re.cheat import CheatError
        try:
            return self.page.engine.r.eval(self.addr.text())
        except (CheatError, AttributeError) as e:
            error(self, str(e))
            return None

    def refresh(self):
        a = self._resolve()
        if a is None:
            return
        self.base = a
        self._asm()
        self._hex()

    def _asm(self):
        import capstone as cs
        proc = self.page.proc
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if self.page.engine.table.ptr_size == 8 else cs.CS_MODE_32)
        code = proc.read(self.base, 600) or b""
        lines, self.lines = [], {}
        region = next((r for r in proc.regions() if r.start <= self.base < r.end), None)
        self.info.setText(f"{region.perms} {escape(region.path or '(anonymous)')}" if region else "unmapped")
        for ins in md.disasm(code, self.base):
            self.lines[len(lines)] = (ins.address, ins.size, bytes(ins.bytes), f"{ins.mnemonic} {ins.op_str}")
            lines.append(f"{self.page.fmt_addr(ins.address):<26} {bytes(ins.bytes).hex(' '):<24} {ins.mnemonic:<7} {ins.op_str}")
            if len(lines) >= 120:
                break
        self.asm.setPlainText("\n".join(lines) or "(no readable code here)")

    def _hex(self):
        data = self.page.proc.read(self.base, 256) or b""
        self.hex.blockSignals(True)
        self.hex.setVerticalHeaderLabels([f"{self.base + r * 16:X}" for r in range(16)])
        for r in range(16):
            row = data[r * 16:(r + 1) * 16]
            for c in range(16):
                txt = f"{row[c]:02X}" if c < len(row) else "??"
                it = self.hex.item(r, c)
                if it is None:
                    self.hex.setItem(r, c, QTableWidgetItem(txt))
                elif it.text() != txt and self.hex.currentItem() is not it:
                    it.setText(txt)
            asc = QTableWidgetItem("".join(chr(b) if 32 <= b < 127 else "." for b in row))
            asc.setFlags(Qt.ItemIsEnabled)
            self.hex.setItem(r, 16, asc)
        self.hex.blockSignals(False)

    def _hex_edit(self, item):
        if item.column() >= 16:
            return
        try:
            b = int(item.text(), 16)
            assert 0 <= b <= 255
        except (ValueError, AssertionError):
            return self._hex()
        addr = self.base + item.row() * 16 + item.column()
        try:
            self.page.proc.write(addr, bytes([b]))
            _audit(self.page.state, "memedit.write", {"pid": self.page.proc.pid, "address": hex(addr), "bytes": f"{b:02x}"})
        except OSError as e:
            error(self, f"Write failed: {e}")
        self._hex()

    def _asm_menu(self, pos):
        n = self.asm.cursorForPosition(pos).blockNumber()
        line = self.lines.get(n)
        menu = self.asm.createStandardContextMenu()
        if line:
            va, size, raw, text = line
            menu.addSeparator()
            menu.addAction(f"Replace with NOPs ({size} bytes) - adds a code patch to the table",
                           lambda: self.page.add_patch(va, b"\x90" * size, raw, f"NOP: {text}"))
            menu.addAction("Assemble here… - adds a code patch to the table", lambda: self._assemble(va, size, raw, text))
            menu.addAction("Find out what accesses this instruction's memory… (select the value instead)").setEnabled(False)
        menu.exec(self.asm.viewport().mapToGlobal(pos))

    def _assemble(self, va, size, raw, text):
        t, ok = QInputDialog.getText(self, "Assemble", f"New instruction(s) at {va:X} (separate with ;)", text=text)
        if not ok or not t.strip():
            return
        try:
            from keystone import KS_ARCH_X86, KS_MODE_32, KS_MODE_64, Ks
            ks = Ks(KS_ARCH_X86, KS_MODE_64 if self.page.engine.table.ptr_size == 8 else KS_MODE_32)
            enc = bytes(ks.asm(t, va)[0] or b"")
        except ImportError:
            return error(self, "Assembling needs keystone-engine (pip install keystone-engine).")
        except Exception as e:
            return error(self, f"Cannot assemble: {e}")
        if len(enc) > size:
            # take whole following instructions too
            import capstone as cs
            md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if self.page.engine.table.ptr_size == 8 else cs.CS_MODE_32)
            code = self.page.proc.read(va, 64) or b""
            n = 0
            for ins in md.disasm(code, va):
                n += ins.size
                if n >= len(enc):
                    break
            size = n
            raw = code[:size]
        enc = enc + b"\x90" * (size - len(enc))
        self.page.add_patch(va, enc, raw, f"asm: {t}")

    def closeEvent(self, e):
        self.timer.stop()
        super().closeEvent(e)


class WatchDialog(QDialog):
    """'Find out what writes to / accesses this address'."""

    def __init__(self, page, address: int, size: int, mode: str):
        super().__init__(page)
        self.page = page
        self.setAttribute(Qt.WA_DeleteOnClose)
        self.setWindowTitle(f"The following instructions {'write to' if mode == 'write' else 'access'} {address:X}")
        self.resize(980, 460)
        lay = QVBoxLayout(self)
        self.status = QLabel("Attaching…")
        lay.addWidget(self.status)
        self.table = DataTable(columns=["count", "address", "instruction", "registers"])
        self.table.view.doubleClicked.connect(lambda *_: self.show_in_viewer())
        lay.addWidget(self.table, 1)
        nop = QPushButton("Replace with NOPs (code patch)")
        nop.clicked.connect(self.replace_nop)
        view = QPushButton("Show in memory viewer")
        view.clicked.connect(self.show_in_viewer)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop)
        lay.addLayout(hrow(nop, view, None, self.stop_btn))
        from dft.re.watch import WatchError, Watcher
        self.w = None
        try:
            self.w = Watcher(page.proc, address, size, mode, page.engine.table.ptr_size)
            self.w.start()
            self.status.setText(f"Watching {address:X} ({size} bytes, {mode}) with a hardware breakpoint. "
                                "Do the thing in the program that changes the value.")
            _audit(page.state, "memedit.watch_started", {"pid": page.proc.pid, "address": hex(address), "mode": mode})
        except WatchError as e:
            self.status.setText(f"<span style='color:#ef4444'>{escape(str(e))}</span>")
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._refresh)
        self.timer.start(300)

    def _refresh(self):
        if not self.w:
            return
        rows = [{**h.row(), "address": self.page.fmt_addr(h.address), "_va": h.address, "_size": h.size, "_raw": h.raw}
                for h in self.w.hits()]
        if [r["count"] for r in rows] != [r["count"] for r in self.table.model.rows]:
            self.table.set_rows(rows)
        if self.w.error:
            self.status.setText(f"<span style='color:#ef4444'>{escape(self.w.error)}</span>")
        elif not self.w.running:
            self.status.setText(self.status.text().split(" - ")[0] + " - stopped")
            self.stop_btn.setEnabled(False)

    def _sel(self):
        r = self.table.current_row()
        return r if r else None

    def replace_nop(self):
        r = self._sel()
        if not r or not r["_size"]:
            return error(self, "Select an instruction first.")
        self.page.add_patch(r["_va"], b"\x90" * r["_size"], r["_raw"], f"NOP: {r['instruction']}")

    def show_in_viewer(self):
        r = self._sel()
        if r:
            self.page.memory_view(r["_va"])

    def stop(self):
        if self.w:
            self.w.stop()
        self._refresh()

    def closeEvent(self, e):
        self.timer.stop()
        if self.w:
            self.w.stop()
        super().closeEvent(e)


class PointerScanDialog(QDialog):
    def __init__(self, page, address: int = 0, vtype: str = "int32"):
        super().__init__(page)
        self.page = page
        self.vtype = vtype
        self.setAttribute(Qt.WA_DeleteOnClose)
        self.setWindowTitle("Pointer scanner")
        self.resize(1000, 640)
        lay = QVBoxLayout(self)
        f = QFormLayout()
        self.target = QLineEdit(f"{address:X}" if address else "")
        self.levels = QSpinBox()
        self.levels.setRange(1, 7)
        self.levels.setValue(4)
        self.offset = QLineEdit("1000")
        self.neg = QCheckBox("Allow negative offsets")
        f.addRow("Address to find", self.target)
        f.addRow("Max level", self.levels)
        f.addRow("Max offset (hex)", self.offset)
        f.addRow("", self.neg)
        lay.addLayout(f)
        scan = QPushButton("Scan")
        scan.setObjectName("Primary")
        scan.clicked.connect(self.scan)
        self.rescan_btn = QPushButton("Rescan (new address after a restart)…")
        self.rescan_btn.clicked.connect(lambda: self.rescan("address"))
        self.rescan_val = QPushButton("Rescan by value…")
        self.rescan_val.clicked.connect(lambda: self.rescan("value"))
        save = QPushButton("Save results…")
        save.clicked.connect(self.save)
        load = QPushButton("Load results…")
        load.clicked.connect(self.load)
        self.count = QLabel()
        lay.addLayout(hrow(scan, self.rescan_btn, self.rescan_val, save, load, 1, self.count))
        self.table = DataTable(columns=["base", "offsets", "levels", "points_to", "value"])
        self.table.view.doubleClicked.connect(lambda *_: self.add())
        lay.addWidget(self.table, 1)
        add = QPushButton("Add selected to cheat table")
        add.clicked.connect(self.add)
        lay.addWidget(add, alignment=Qt.AlignRight)
        self.paths = []

    def _show(self):
        from dft.re.pointerscan import resolve_path
        from dft.re.memscan import decode
        eng = self.page.engine
        rows = []
        for p in self.paths[:5000]:
            a = resolve_path(eng.r, p)
            raw = self.page.proc.read(a, 8) if a is not None else None
            rows.append({**p.row(), "points_to": f"{a:X}" if a is not None else "??",
                         "value": decode(self.vtype, raw) if raw and self.vtype not in ("string", "utf16", "bytes") else "", "_p": p})
        self.table.set_rows(rows)
        self.count.setText(f"{len(self.paths):,} pointer path(s)")

    def scan(self):
        if not self.page.engine:
            return error(self, "Attach to a process first.")
        try:
            target = self.page.engine.r.eval(self.target.text())
            max_off = int(self.offset.text(), 16)
        except Exception as e:
            return error(self, f"Invalid input: {e}")
        from dft.re.pointerscan import PointerMap
        proc, ptr, lv, neg = self.page.proc, self.page.engine.table.ptr_size, self.levels.value(), self.neg.isChecked()

        def work(progress=None, cancelled=None):
            pm = PointerMap(proc, ptr, cancelled, progress).build()
            return pm.scan(target, lv, max_off, allow_negative=neg)

        def done(paths):
            self.paths = paths
            self._show()
            _audit(self.page.state, "memedit.pointer_scan", {"pid": proc.pid, "target": hex(target), "paths": len(paths)})
        self.page.main.run_task(Task("Pointer scan", work), done)

    def rescan(self, how):
        if not self.paths:
            return error(self, "Scan or load results first.")
        from dft.re.memscan import encode
        from dft.re.pointerscan import rescan
        if how == "address":
            t, ok = QInputDialog.getText(self, "Rescan", "The value's address in this session:")
            if not ok:
                return
            try:
                kw = {"address": self.page.engine.r.eval(t)}
            except Exception as e:
                return error(self, str(e))
        else:
            t, ok = QInputDialog.getText(self, "Rescan", f"Current value ({self.vtype}):")
            if not ok:
                return
            try:
                kw = {"value_bytes": encode(self.vtype, float(t) if self.vtype in ("float", "double") else int(t, 0))}
            except Exception as e:
                return error(self, str(e))
        before = len(self.paths)
        self.paths = rescan(self.page.proc, self.paths, self.page.engine.table.ptr_size, **kw)
        self._show()
        self.page.notify(f"Rescan kept {len(self.paths):,} of {before:,} paths")

    def save(self):
        if not self.paths:
            return
        p, _ = QFileDialog.getSaveFileName(self, "Save pointer scan", "pointers.json", "JSON (*.json)")
        if p:
            import json
            Path(p).write_text(json.dumps([{"module": x.module, "base_offset": x.base_offset, "offsets": x.offsets} for x in self.paths]))

    def load(self):
        p, _ = QFileDialog.getOpenFileName(self, "Load pointer scan", "", "JSON (*.json)")
        if p:
            import json
            from dft.re.pointerscan import PointerPath
            self.paths = [PointerPath(d["module"], int(d["base_offset"]), [int(o) for o in d["offsets"]])
                          for d in json.loads(Path(p).read_text())]
            self._show()

    def add(self):
        r = self.table.current_row()
        if not r:
            return
        from dft.re.cheat import Entry
        p = r["_p"]
        e = Entry(f"Pointer {p.text()}", "pointer", p.base_expr, [f"{o:X}" for o in p.offsets], self.vtype)
        self.page.table.entries.append(e)
        self.page.rebuild()


class _LogBridge(QObject):
    line = Signal(str)


class BaseFinderDialog(QDialog):
    """One click: find a base address / pointer chain for a value without restarting the program."""

    def __init__(self, page, address: int, vtype: str = "int32", entry=None):
        super().__init__(page)
        from dft.re.memscan import TYPES
        import numpy as np
        self.page, self.address, self.vtype, self.entry = page, address, vtype, entry
        self.size = np.dtype(TYPES[vtype]).itemsize if vtype in TYPES else 4
        self.setAttribute(Qt.WA_DeleteOnClose)
        self.setWindowTitle(f"Find base address of {address:X}")
        self.resize(1050, 640)
        lay = QVBoxLayout(self)
        intro = QLabel("Finds where this value's address comes from (a static address inside the game plus pointer offsets), "
                       "so your cheat table keeps working after the game restarts. <b>Keep the game running and keep playing "
                       "while it works</b>: the game's own code confirms the right offset and the live check throws out "
                       "chains that only work by chance.")
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.use_code = QCheckBox("Ask the game's code (watch which instructions use the value)")
        self.use_code.setChecked(True)
        self.watch_s = QSpinBox()
        self.watch_s.setRange(1, 60)
        self.watch_s.setValue(5)
        self.watch_s.setSuffix(" s")
        self.validate_s = QSpinBox()
        self.validate_s.setRange(0, 600)
        self.validate_s.setValue(8)
        self.validate_s.setSuffix(" s")
        self.levels = QSpinBox()
        self.levels.setRange(1, 7)
        self.levels.setValue(5)
        self.max_off = QLineEdit("1000")
        self.max_off.setMaximumWidth(80)
        lay.addLayout(hrow(self.use_code, self.watch_s, QLabel("  Live check"), self.validate_s, QLabel("  Max level"), self.levels,
                           QLabel("  Max offset (hex)"), self.max_off, None))
        self.go_btn = QPushButton("Find base address")
        self.go_btn.setObjectName("Primary")
        self.go_btn.clicked.connect(self.run)
        lay.addLayout(hrow(self.go_btn, None))
        split = QSplitter(Qt.Vertical)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setFont(mono())
        split.addWidget(self.log)
        self.table = DataTable(columns=["base", "offsets", "levels", "confirmed_by_code", "live_checks", "score", "notes"])
        self.table.view.doubleClicked.connect(lambda *_: self.use())
        split.addWidget(self.table)
        split.setSizes([170, 380])
        lay.addWidget(split, 1)
        self.use_btn = QPushButton("Use for this entry" if entry else "Add to cheat table")
        self.use_btn.setObjectName("Primary")
        self.use_btn.clicked.connect(self.use)
        add = QPushButton("Add as new entry")
        add.clicked.connect(lambda: self.use(new=True))
        save = QPushButton("Keep all for a rescan after restart…")
        save.setToolTip("Opens the pointer scanner with these chains: after restarting the game, use Rescan there to keep only "
                        "the ones that still work")
        save.clicked.connect(self.to_pointer_scanner)
        lay.addLayout(hrow(None, save, add, self.use_btn) if entry else hrow(None, save, self.use_btn))
        self.results = []
        self.bridge = _LogBridge()
        self.bridge.line.connect(self.log.appendPlainText)

    def run(self):
        try:
            max_off = int(self.max_off.text(), 16)
        except ValueError:
            return error(self, "Max offset must be hexadecimal.")
        from dft.re.basefinder import find_base
        proc, a, ptr, size = self.page.proc, self.address, self.page.engine.table.ptr_size, self.size
        watch = self.watch_s.value() if self.use_code.isChecked() else 0
        val, lv, emit = self.validate_s.value(), self.levels.value(), self.bridge.line.emit
        self.log.clear()

        def work(progress=None, cancelled=None):
            return find_base(proc, a, ptr, size, lv, max_off, watch, val, progress=progress, cancelled=cancelled, log=emit)

        def done(res):
            self.results = res
            self.table.set_rows([{**r.row(), "_r": r} for r in res[:3000]])
            if res:
                self.table.view.selectRow(0)
            else:
                self.log.appendPlainText("No chain found. Try a higher max level / offset, or check the address still holds the value.")
            _audit(self.page.state, "memedit.find_base", {"pid": proc.pid, "address": hex(a), "results": len(res)})
        self.page.main.run_task(Task("Find base address", work), done)

    def use(self, new=False):
        r = self.table.current_row()
        if not r:
            return
        res = r["_r"]
        from dft.re.cheat import Entry
        if res.path is None:
            addr, offs, kind = res.expression, [], "address"
        else:
            addr, offs, kind = res.path.base_expr, [f"{o:X}" for o in res.path.offsets], "pointer"
        if self.entry and not new:
            self.entry.address, self.entry.offsets, self.entry.kind = addr, offs, kind
            self.page.notify(f"{self.entry.description} now uses {res.expression}")
        else:
            desc = self.entry.description if self.entry else "No description"
            self.page.table.entries.append(Entry(desc, kind, addr, offs, self.vtype))
            self.page.notify(f"Added {res.expression}")
        self.page.rebuild()
        if self.page.engine and self.page.engine.address(self.entry or self.page.table.entries[-1]) != self.address:
            error(self, "Warning: this chain no longer points to the original address (the game moved the value).")

    def to_pointer_scanner(self):
        if not self.results:
            return
        d = PointerScanDialog(self.page, self.address, self.vtype)
        d.paths = [r.path for r in self.results if r.path is not None]
        d._show()
        d.show()


class StructureDialog(QDialog):
    """Dissect the memory around a value: neighbouring fields as int / float / pointer / text."""

    TYPES = ["int32", "float", "int64", "double", "int16", "uint8", "string"]

    def __init__(self, page, address_expr: str, offsets: list[int] | None = None, vtype="int32", title=""):
        super().__init__(page)
        self.page = page
        self.expr, self.offsets = address_expr, list(offsets or [])
        self.setAttribute(Qt.WA_DeleteOnClose)
        self.setWindowTitle(f"Dissect structure - {title or self.spec_text()}")
        self.resize(1050, 700)
        lay = QVBoxLayout(self)
        self.before = QSpinBox()
        self.before.setRange(0, 0x1000)
        self.before.setSingleStep(0x10)
        self.before.setValue(0x40)
        self.before.setDisplayIntegerBase(16)
        self.after = QSpinBox()
        self.after.setRange(0x10, 0x4000)
        self.after.setSingleStep(0x40)
        self.after.setValue(0x100)
        self.after.setDisplayIntegerBase(16)
        self.step = QComboBox()
        self.step.addItems(["4", "8"])
        self.info = QLabel()
        self.info.setObjectName("Muted")
        for w in (self.before, self.after):
            w.valueChanged.connect(self.refresh)
        self.step.currentTextChanged.connect(self.refresh)
        lay.addLayout(hrow(QLabel("Show before (hex)"), self.before, QLabel("after (hex)"), self.after, QLabel("step"), self.step,
                           1, self.info))
        tip = QLabel("Values next to yours often belong to the same object (gold next to health). Right-click a row to add it to "
                     "the table with the same base and pointer path; double-click a pointer to open what it points to.")
        tip.setWordWrap(True)
        tip.setObjectName("Muted")
        lay.addWidget(tip)
        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(["offset", "address", "hex", "int32", "float", "int64 / pointer", "text"])
        self.table.setFont(mono())
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._menu)
        self.table.cellDoubleClicked.connect(lambda r, c: self._follow(r))
        lay.addWidget(self.table, 1)
        self.rows: list[int] = []
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(500)
        self.refresh()

    def spec_text(self):
        return self.expr + "".join(f" -> {o:+X}" for o in self.offsets)

    def _entry_spec(self, rel: int):
        """(address expression, offsets) of the field at ``rel`` from the dissected address."""
        if self.offsets:
            return self.expr, self.offsets[:-1] + [self.offsets[-1] + rel]
        return (f"{self.expr}{rel:+X}" if rel else self.expr), []

    def _base(self):
        from dft.re.cheat import Entry
        e = Entry(kind="pointer" if self.offsets else "address", address=self.expr, offsets=[f"{o:X}" for o in self.offsets])
        return self.page.engine.address(e) if self.page.engine else None

    def refresh(self, *_):
        import struct
        base = self._base()
        if base is None:
            self.info.setText("<span style='color:#ef4444'>address cannot be resolved</span>")
            return
        self.info.setText(f"{self.spec_text()} = {base:X}")
        step = int(self.step.currentText())
        start = base - self.before.value()
        start -= start % step
        n = (base + self.after.value()) - start
        data = self.page.proc.read(start, n) or b""
        rels = [start + i - base for i in range(0, len(data) - step + 1, step)]
        if rels != self.rows:
            self.rows = rels
            self.table.setRowCount(len(rels))
        for row, rel in enumerate(rels):
            i = rel + base - start
            b = data[i:i + 8].ljust(8, b"\0")
            i32, f32 = struct.unpack_from("<i", b)[0], struct.unpack_from("<f", b)[0]
            q = struct.unpack_from("<Q", b)[0]
            ptr = ""
            if step == 8 or rel % 8 == 0:
                ptr = self._describe_ptr(q)
            ftxt = f"{f32:.6g}" if abs(f32) < 1e12 and (f32 == 0 or abs(f32) > 1e-6) else ""
            txt = "".join(chr(c) if 32 <= c < 127 else "." for c in b[:step])
            vals = (f"{rel:+X}", f"{base + rel:X}", b[:step].hex(" "), str(i32), ftxt, ptr or (str(q) if step == 8 else ""), txt)
            for c, v in enumerate(vals):
                it = self.table.item(row, c)
                if it is None:
                    it = QTableWidgetItem(v)
                    self.table.setItem(row, c, it)
                elif it.text() != v:
                    it.setText(v)
                    if c in (3, 4, 5):
                        it.setForeground(QBrush(QColor("#ef4444")))      # changed since the last refresh
                else:
                    if c in (3, 4, 5):
                        it.setForeground(QBrush())
            if rel == 0:
                for c in range(7):
                    self.table.item(row, c).setBackground(QBrush(QColor(96, 165, 250, 60)))

    def _describe_ptr(self, v: int) -> str:
        if v < 0x10000:
            return ""
        for r in self.page.proc.regions():
            if r.start <= v < r.end:
                return f"→ {self.page.fmt_addr(v)}" + ("" if any(m.base <= v < m.end for m in self.page.mods)
                                                       else f"  ({r.path or 'heap/anon'})")
        return ""

    def _rel(self, row):
        return self.rows[row] if 0 <= row < len(self.rows) else None

    def _menu(self, pos):
        row = self.table.rowAt(pos.y())
        rel = self._rel(row)
        if rel is None:
            return
        m = QMenu(self)
        for t in self.TYPES:
            m.addAction(f"Add to cheat table as {t}", lambda t=t: self.add(rel, t))
        m.addSeparator()
        ptr = self.table.item(row, 5).text().startswith("→")
        a = m.addAction("Open what this points to", lambda: self._follow(row))
        a.setEnabled(ptr)
        m.addAction("Find base address of this field…", lambda: self.page.find_base(self._base() + rel, "int32"))
        m.exec(self.table.viewport().mapToGlobal(pos))

    def add(self, rel, vtype):
        from dft.re.cheat import Entry
        expr, offs = self._entry_spec(rel)
        e = Entry(f"Field {rel:+X}", "pointer" if offs else "address", expr, [f"{o:X}" for o in offs], vtype,
                  length=16 if vtype == "string" else 16)
        self.page.table.entries.append(e)
        self.page.rebuild()
        self.page.notify(f"Added field {rel:+X} ({vtype})")

    def _follow(self, row):
        rel = self._rel(row)
        if rel is None or not self.table.item(row, 5).text().startswith("→"):
            return
        expr, offs = self._entry_spec(rel)
        StructureDialog(self.page, expr, offs + [0]).show()

    def closeEvent(self, e):
        self.timer.stop()
        super().closeEvent(e)


# ======================================================================== page
class _Bridge(QObject):
    activated = Signal(str)
    status = Signal(str)


class MemoryEditorWorkspace(Workspace):
    title = "Memory editor"
    subtitle = ("Scan and edit the memory of running programs you own: cheat tables, freezing, pointers, hotkeys, "
                "'find what writes'. Never attach to malware running on this computer.")

    def __init__(self, state, main):
        super().__init__(state, main)
        from dft.re.cheat import CheatTable
        self.proc = None
        self.engine = None
        self.scanner = None
        self.table = CheatTable()
        self.table_path: str | None = None
        self.children_procs = []
        self.last_argv: list[str] | None = None
        self.last_comm: str | None = None
        self._autoattach_tick = 0
        self.mods = []
        self.items: dict[str, QTreeWidgetItem] = {}
        self.shortcuts: list[QShortcut] = []
        self.portal = None
        self.bridge = _Bridge()
        self.bridge.activated.connect(self._hotkey_fired)
        self.bridge.status.connect(self._portal_status)
        lay = vbox(self)
        # ---- top bar
        self.proc_label = QLabel("<b>No process selected</b>")
        sel = QPushButton("Select process…")
        sel.setObjectName("Primary")
        sel.clicked.connect(self.select_process)
        b_open = QPushButton("Open table…")
        b_open.clicked.connect(self.open_table)
        b_save = QPushButton("Save table…")
        b_save.clicked.connect(self.save_table)
        b_exp = QPushButton("Export .CT…")
        b_exp.setToolTip("Save in Cheat Engine's .CT format (code patches become simple auto-assembler scripts)")
        b_exp.clicked.connect(self.export_ct)
        self.restart_btn = QPushButton("Restart program")
        self.restart_btn.setToolTip("Restart the program DFT started and re-attach, keeping the cheat table")
        self.restart_btn.clicked.connect(self.restart_program)
        self.restart_btn.setEnabled(False)
        self.auto_attach = QCheckBox("Re-attach automatically")
        self.auto_attach.setChecked(True)
        self.auto_attach.setToolTip("When the program ends, wait for a process with the same name and attach to it again; "
                                    "pointer entries resolve again by themselves")
        self.autosave = QCheckBox("Auto-save table")
        self.autosave.setChecked(True)
        self.autosave.setToolTip("Saves the table per program in DFT's data folder and loads it again the next time you "
                                 "attach to a program with the same name")
        lay.addLayout(hrow(self.proc_label, 1, self.auto_attach, self.autosave, sel, self.restart_btn, b_open, b_save, b_exp))
        # ---- scan area
        split = QSplitter(Qt.Vertical)
        top = QSplitter()
        rw = QWidget()
        rl = QVBoxLayout(rw)
        rl.setContentsMargins(0, 0, 0, 0)
        self.count = QLabel("Found: 0")
        rl.addWidget(self.count)
        self.results = DataTable(columns=["address", "value", "previous", "first"])
        self.results.view.doubleClicked.connect(lambda *_: self.add_selected_results())
        self.results.view.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.results.view.setContextMenuPolicy(Qt.CustomContextMenu)
        self.results.view.customContextMenuRequested.connect(self._results_menu)
        rl.addWidget(self.results, 1)
        add_res = QPushButton("Add selected to the cheat table ↓")
        add_res.clicked.connect(self.add_selected_results)
        rl.addWidget(add_res, alignment=Qt.AlignRight)
        top.addWidget(rw)
        sw = QWidget()
        sl = QVBoxLayout(sw)
        sl.setContentsMargins(0, 0, 0, 0)
        self.first_btn = QPushButton("First Scan")
        self.first_btn.setObjectName("Primary")
        self.first_btn.clicked.connect(self.first_scan)
        self.next_btn = QPushButton("Next Scan")
        self.next_btn.clicked.connect(self.next_scan)
        self.undo_btn = QPushButton("Undo Scan")
        self.undo_btn.clicked.connect(self.undo_scan)
        self.new_btn = QPushButton("New Scan")
        self.new_btn.clicked.connect(self.new_scan)
        sl.addLayout(hrow(self.first_btn, self.next_btn, self.undo_btn, self.new_btn))
        f = QFormLayout()
        self.v1 = QLineEdit()
        self.v1.setPlaceholderText("value")
        self.v1.returnPressed.connect(lambda: (self.next_scan() if self.scanner else self.first_scan()))
        self.v2 = QLineEdit()
        self.v2.setPlaceholderText("and (for 'between')")
        self.hexin = QCheckBox("Hex")
        f.addRow("Value", hline(self.v1, self.hexin))
        f.addRow("", self.v2)
        self.mode = QComboBox()
        self.vtype = QComboBox()
        self.vtype.addItems(VALUE_TYPES)
        self.vtype.setCurrentText("int32")
        self.vtype.currentTextChanged.connect(self._type_changed)
        f.addRow("Scan type", self.mode)
        f.addRow("Value type", self.vtype)
        self.vs_first = QCheckBox("Compare to first scan")
        f.addRow("", self.vs_first)
        sl.addLayout(f)
        og = QGroupBox("Memory scan options")
        ol = QFormLayout(og)
        self.writable = QComboBox()
        self.writable.addItems(["Writable only", "All readable"])
        self.execut = QComboBox()
        self.execut.addItems(["Any", "Executable only", "Not executable"])
        self.fast = QCheckBox("Fast scan (aligned)")
        self.fast.setChecked(True)
        self.pause = QCheckBox("Pause the program while scanning")
        self.rounding = QComboBox()
        self.rounding.addItems(["rounded", "truncated", "exact"])
        self.start_a = QLineEdit("0")
        self.stop_a = QLineEdit("7FFFFFFFFFFF")
        self.region = QLineEdit()
        self.region.setPlaceholderText("only in module / mapping containing… (e.g. game.exe, [heap])")
        self.case = QCheckBox("Case sensitive (text)")
        self.case.setChecked(True)
        ol.addRow("Memory", self.writable)
        ol.addRow("Executable", self.execut)
        ol.addRow("", self.fast)
        ol.addRow("", self.pause)
        ol.addRow("Float rounding", self.rounding)
        ol.addRow("Start / stop", hline(self.start_a, self.stop_a))
        ol.addRow("Region", self.region)
        ol.addRow("", self.case)
        sl.addWidget(og)
        sl.addStretch()
        top.addWidget(sw)
        top.setSizes([620, 420])
        split.addWidget(top)
        # ---- cheat table
        tw = QWidget()
        tl = QVBoxLayout(tw)
        tl.setContentsMargins(0, 0, 0, 0)
        b_add = QPushButton("Add address manually…")
        b_add.clicked.connect(self.add_manual)
        b_grp = QPushButton("Add group")
        b_grp.clicked.connect(self.add_group)
        b_mem = QPushButton("Memory view")
        b_mem.clicked.connect(lambda: self.memory_view(self._selected_address() or 0))
        b_base = QPushButton("Find base address")
        b_base.setObjectName("Primary")
        b_base.setToolTip("Select an entry, then click: finds a static base + pointer offsets so it survives restarts")
        b_base.clicked.connect(self.find_base_selected)
        b_dis = QPushButton("Dissect structure")
        b_dis.setToolTip("Show the memory around the selected entry as fields (find gold next to health, etc.)")
        b_dis.clicked.connect(self.dissect_selected)
        b_ptr = QPushButton("Pointer scanner")
        b_ptr.clicked.connect(lambda: self.pointer_scan())
        self.hk_label = QLabel("Hotkeys: only while DFT has focus")
        self.hk_label.setObjectName("Muted")
        self.hk_btn = QPushButton("Enable system-wide hotkeys")
        self.hk_btn.setToolTip("Registers the table's hotkeys with the desktop (KDE/GNOME ask you to confirm them) "
                               "so they also work while the game has focus.")
        self.hk_btn.clicked.connect(self.enable_portal)
        tl.addLayout(hrow(b_add, b_grp, b_base, b_dis, b_mem, b_ptr, 1, self.hk_label, self.hk_btn))
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Active", "Description", "Address", "Type", "Value", "Hotkeys"])
        self.tree.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._tree_menu)
        self.tree.itemDoubleClicked.connect(self._tree_double)
        self.tree.itemChanged.connect(self._tree_changed)
        hdr = self.tree.header()
        for i, w in enumerate((60, 260, 230, 90, 180)):
            hdr.resizeSection(i, w)
        hdr.setStretchLastSection(True)
        self.tree.setFont(mono())
        tl.addWidget(self.tree, 1)
        split.addWidget(tw)
        split.setSizes([430, 330])
        lay.addWidget(split, 1)
        del_act = QAction(self.tree)
        del_act.setShortcut(QKeySequence.Delete)
        del_act.triggered.connect(self.delete_selected)
        self.tree.addAction(del_act)
        sp = QAction(self.tree)
        sp.setShortcut(QKeySequence(Qt.Key_Space))
        sp.triggered.connect(self._toggle_selected)
        self.tree.addAction(sp)
        ent = QAction(self.tree)
        ent.setShortcuts([QKeySequence(Qt.Key_Return), QKeySequence(Qt.Key_Enter)])
        ent.triggered.connect(lambda: self.change_values(self._selected_entries()))
        self.tree.addAction(ent)
        cp = QAction(self.tree)
        cp.setShortcut(QKeySequence.Copy)
        cp.triggered.connect(self._copy_selected)
        self.tree.addAction(cp)
        self.save_timer = QTimer(self)
        self.save_timer.setSingleShot(True)
        self.save_timer.timeout.connect(self._autosave)
        self._type_changed()
        self._update_buttons()
        self.freeze_timer = QTimer(self)
        self.freeze_timer.timeout.connect(self._freeze_tick)
        self.freeze_timer.start(100)
        self.view_timer = QTimer(self)
        self.view_timer.timeout.connect(self._view_tick)
        self.view_timer.start(400)

    # ------------------------------------------------------------------ helpers
    def refresh(self):
        pass

    def fmt_addr(self, a: int) -> str:
        for m in self.mods:
            if m.base <= a < m.end:
                return f"{m.name}+{a - m.base:X}"
        return f"{a:X}"

    def _num(self, text: str):
        t = text.strip()
        if self.vtype.currentText() in ("string", "utf16", "bytes"):
            return t
        if self.hexin.isChecked() or t.lower().startswith("0x"):
            return int(t[2:] if t.lower().startswith("0x") else t, 16)
        if self.vtype.currentText() in ("float", "double"):
            return t                                     # keep the text so rounding sees the decimals typed
        return int(float(t)) if "." in t else int(t, 0)

    def _type_changed(self, *_):
        text = self.vtype.currentText() in ("string", "utf16", "bytes")
        self.rounding.setEnabled(self.vtype.currentText() in ("float", "double"))
        self.case.setEnabled(self.vtype.currentText() == "string")
        self.fast.setEnabled(not text)
        if text:
            self.v1.setPlaceholderText("text" if self.vtype.currentText() != "bytes" else "bytes, ?? = wildcard: 89 46 ?? 8B")

    def _update_buttons(self):
        has = self.scanner is not None and self.scanner.scans > 0
        self.first_btn.setEnabled(self.proc is not None and not has)
        self.next_btn.setEnabled(has)
        self.undo_btn.setEnabled(has and bool(self.scanner.history))
        self.new_btn.setEnabled(has)
        self.vtype.setEnabled(not has)
        self.vs_first.setEnabled(has)
        cur = self.mode.currentData()
        self.mode.blockSignals(True)
        self.mode.clear()
        for label, key in (NEXT_MODES if has else FIRST_MODES):
            self.mode.addItem(label, key)
        i = self.mode.findData(cur)
        self.mode.setCurrentIndex(i if i >= 0 else 0)
        self.mode.blockSignals(False)

    # ------------------------------------------------------------------ process
    def select_process(self):
        d = ProcessDialog(self, self)
        if d.exec() and d.pid:
            self.attach(d.pid)

    def attach(self, pid: int, quiet: bool = False):
        from dft.re.cheat import CheatEngine, process_ptr_size
        from dft.re.memscan import modules, open_process
        try:
            proc = open_process(pid)
            proc.regions()
            if proc.read(next(r.start for r in proc.regions() if r.readable), 1) is None:
                raise PermissionError("memory not readable")
        except Exception as e:
            if quiet:
                return False
            from dft.re.memscan import access_hint
            return error(self, f"Cannot open PID {pid}: {e}", access_hint())
        if self.proc:
            self.proc.close()
        self.proc = proc
        ptr = process_ptr_size(proc)
        name = open(f"/proc/{pid}/comm").read().strip() if os.name != "nt" else str(pid)
        exe = next((m.name for m in modules(proc) if m.name.lower().endswith(".exe")), None)
        same = self.table.process in (exe, name) and bool(self.table.entries)
        if not same:
            self._autosave()
            if self.autosave.isChecked():
                self._autoload(exe or name)
        for e, _ in self.table.walk():
            if e.kind == "patch":
                e.active = False                # a new process has the original code again
        self.table.process = exe or name
        self.table.ptr_size = ptr
        self.last_comm = name
        self.engine = CheatEngine(proc, self.table)
        self.mods = modules(proc)
        self.proc_label.setText(f"<b>{escape(exe or name)}</b> · PID {pid} · {self.table.ptr_size * 8}-bit")
        _audit(self.state, "memedit.attached", {"pid": pid, "name": exe or name})
        self.restart_btn.setEnabled(bool(self.last_argv) and any(p.pid == pid for p in self.children_procs))
        self.new_scan()
        self.rebuild()
        if same and quiet:
            self.notify(f"Re-attached to {exe or name} (PID {pid}); pointer entries resolve again")
        return True

    def _alive(self) -> bool:
        if not self.proc:
            return False
        if os.name != "nt" and not os.path.exists(f"/proc/{self.proc.pid}"):
            self.proc_label.setText(self.proc_label.text().split(" · ")[0] + " · <span style='color:#ef4444'>process ended</span>"
                                    + (" · waiting for it to start again…" if self.auto_attach.isChecked() else ""))
            self.proc.close()
            self.proc = self.engine = self.scanner = None
            self._update_buttons()
            return False
        return True

    # ------------------------------------------------------------------ scanning
    def _make_scanner(self):
        from dft.re.memscan import Scanner
        ex = {"Any": None, "Executable only": True, "Not executable": False}[self.execut.currentText()]
        try:
            start, stop = int(self.start_a.text() or "0", 16), int(self.stop_a.text() or "7FFFFFFFFFFF", 16)
        except ValueError:
            raise ValueError("start/stop must be hexadecimal addresses")
        return Scanner(self.proc, self.vtype.currentText(), self.writable.currentIndex() == 0, self.fast.isChecked(),
                       self.region.text().strip(), start=start, stop=stop, executable=ex, pause=self.pause.isChecked(),
                       float_mode=self.rounding.currentText())

    def first_scan(self):
        if not self._alive():
            return error(self, "Select a process first.")
        mode = self.mode.currentData()
        if mode != "unknown" and not self.v1.text().strip():
            return error(self, "Enter a value.")
        if mode == "between" and not self.v2.text().strip():
            return error(self, "Enter both values.")
        try:
            sc = self._make_scanner()
            v1 = self._num(self.v1.text()) if self.v1.text().strip() else None
            v2 = self._num(self.v2.text()) if self.v2.text().strip() else None
        except ValueError as e:
            return error(self, str(e))
        ic = not self.case.isChecked()

        def work(progress=None, cancelled=None):
            sc.progress, sc.cancelled = progress or sc.progress, cancelled or sc.cancelled
            return sc.first_scan(mode, v1, v2, ignore_case=ic)

        def done(n):
            self.scanner = sc
            self.count.setText(f"Found: {n:,}" if mode != "unknown" else f"{n:,} values recorded - change the value in the program, then Next Scan")
            self._update_buttons()
            self._show_results()
        self.main.run_task(Task("First scan", work), done)

    def next_scan(self):
        if not self.scanner or not self._alive():
            return
        mode = self.mode.currentData()
        if mode in ("exact", "increased_by", "decreased_by", "bigger", "smaller", "between") and not self.v1.text().strip():
            return error(self, "Enter a value.")
        try:
            v1 = self._num(self.v1.text()) if self.v1.text().strip() else None
            v2 = self._num(self.v2.text()) if self.v2.text().strip() else None
        except ValueError as e:
            return error(self, str(e))
        sc, against = self.scanner, "first" if self.vs_first.isChecked() else "last"

        def work(progress=None, cancelled=None):
            sc.progress, sc.cancelled = progress or sc.progress, cancelled or sc.cancelled
            return sc.next_scan(mode, v1, v2, against=against)

        def done(n):
            self.count.setText(f"Found: {n:,}")
            self._update_buttons()
            self._show_results()
        self.main.run_task(Task("Next scan", work), done)

    def undo_scan(self):
        if self.scanner and self.scanner.history:
            n = self.scanner.undo()
            self.count.setText(f"Found: {n:,} (undone)")
            self._update_buttons()
            self._show_results()

    def new_scan(self):
        self.scanner = None
        self.results.set_rows([])
        self.count.setText("Found: 0")
        self._update_buttons()

    def _show_results(self):
        sc = self.scanner
        if not sc or sc.snapshot is not None or not self._alive():
            return
        try:
            rows = sc.results(2000)
        except Exception:
            return
        first = {}
        if sc.first and sc.first[1] is not None and rows and sc.vtype not in ("string", "utf16", "bytes"):
            import numpy as np
            fa, fv = sc.first
            for r in rows:
                i = int(np.searchsorted(fa, r["address"]))
                if i < fa.size and int(fa[i]) == r["address"]:
                    first[r["address"]] = fv[i].item()
        hexv = self.hexin.isChecked()

        def f(v):
            if v is None:
                return "??"
            if hexv and isinstance(v, int):
                return f"{v:X}"
            return f"{v:.6g}" if isinstance(v, float) else str(v)
        self.results.set_rows([{"address": self.fmt_addr(r["address"]), "value": f(r["value"]), "previous": f(r.get("previous")),
                                "first": f(first.get(r["address"])), "_a": r["address"]} for r in rows])

    def _selected_results(self):
        rows = self.results.selected_rows()
        if not rows and self.results.current_row():
            rows = [self.results.current_row()]
        return rows

    def add_selected_results(self):
        from dft.re.cheat import Entry
        rows = self._selected_results()
        for r in rows:
            self.table.entries.append(Entry("No description", "address", self._expr(r["_a"]), vtype=self.scanner.vtype,
                                            length=max(self.scanner.text_len, 1) if self.scanner.vtype in ("string", "utf16", "bytes") else 16,
                                            show_hex=self.hexin.isChecked()))
        if rows:
            self.rebuild()

    def _results_menu(self, pos):
        r = self.results.current_row()
        if not r:
            return
        m = QMenu(self)
        m.addAction("Add to cheat table", self.add_selected_results)
        m.addAction("Browse this memory region", lambda: self.memory_view(r["_a"]))
        m.addAction("Find out what writes to this address", lambda: self.watch(r["_a"], "write", self.scanner.vtype))
        m.addAction("Find out what accesses this address", lambda: self.watch(r["_a"], "access", self.scanner.vtype))
        m.addAction("Find base address (survives restarts)…", lambda: self.find_base(r["_a"], self.scanner.vtype))
        m.addAction("Dissect structure here…", lambda: StructureDialog(self, self._expr(r["_a"]), [], self.scanner.vtype).show())
        m.addAction("Pointer scan for this address", lambda: self.pointer_scan(r["_a"], self.scanner.vtype))
        m.exec(self.results.view.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------ cheat table tree
    def rebuild(self):
        self.tree.blockSignals(True)
        self.tree.clear()
        self.items = {}

        def add(parent, e):
            it = QTreeWidgetItem()
            it.setData(0, Qt.UserRole, e.id)
            flags = Qt.ItemIsEnabled | Qt.ItemIsSelectable
            if e.kind != "unsupported_script":
                flags |= Qt.ItemIsUserCheckable
            it.setFlags(flags)
            if e.kind != "unsupported_script":
                it.setCheckState(0, Qt.Checked if e.active else Qt.Unchecked)
            it.setText(1, e.description)
            typ = {"group": "group", "patch": "code patch", "unsupported_script": "CE script (text)"}.get(e.kind, e.vtype)
            if e.kind in ("address", "pointer") and e.freeze_mode != "set" and e.active:
                typ += " ↑" if e.freeze_mode == "allow_increase" else " ↓"
            it.setText(3, typ)
            it.setText(5, ", ".join(h.keys for h in e.hotkeys))
            if e.color:
                for c in range(6):
                    it.setForeground(c, QBrush(QColor(e.color)))
            if e.kind == "group":
                f = it.font(1)
                f.setBold(True)
                it.setFont(1, f)
            (parent.addChild(it) if parent else self.tree.addTopLevelItem(it))
            self.items[e.id] = it
            for c in e.children:
                add(it, c)
        for e in self.table.entries:
            add(None, e)
        self.tree.expandAll()
        self.tree.blockSignals(False)
        self._view_tick(force=True)
        self._register_hotkeys()
        if self.autosave.isChecked():
            self.save_timer.start(1000)

    def _view_tick(self, force=False):
        if self.proc is None and self.last_comm and self.auto_attach.isChecked():
            self._autoattach_tick += 1
            if self._autoattach_tick % 3 == 0:
                self._try_reattach()
        if not force and not self.isVisible():
            return
        if self.scanner and self.isVisible() and not force:
            self._show_results_light()
        if not self.engine or not self._alive():
            return
        self.tree.blockSignals(True)
        for e, _ in self.table.walk():
            it = self.items.get(e.id)
            if not it:
                continue
            if e.kind in ("group", "unsupported_script"):
                continue
            a = self.engine.address(e)
            if e.kind == "pointer":
                it.setText(2, f"P->{a:X}" if a is not None else "P->??")
            elif e.kind == "patch":
                it.setText(2, self.fmt_addr(a) if a is not None else "??")
            else:
                it.setText(2, e.address if not re.fullmatch(r"[0-9A-Fa-f]+", e.address or "") else self.fmt_addr(a or 0))
            v = self.engine.read(e)
            txt = self.engine.format(e, v) if e.kind != "patch" else (("enabled" if e.active else "disabled") + (f"  [{v}]" if v else ""))
            if it.text(4) != txt:
                it.setText(4, txt)
            err = self.engine.errors.get(e.id)
            it.setToolTip(2, err or "")
            st = Qt.Checked if e.active else Qt.Unchecked
            if it.checkState(0) != st:
                it.setCheckState(0, st)
        self.tree.blockSignals(False)

    def _show_results_light(self):
        """Refresh the visible result values (cheap: first 2000 rows)."""
        if not hasattr(self, "_res_tick"):
            self._res_tick = 0
        self._res_tick += 1
        if self._res_tick % 3 == 0:
            self._show_results()

    def _freeze_tick(self):
        if self.engine and self.proc and (os.name == "nt" or os.path.exists(f"/proc/{self.proc.pid}")):
            self.engine.tick()

    def _entry(self, item):
        return self.table.find(item.data(0, Qt.UserRole)) if item else None

    def _selected_entries(self):
        return [e for e in (self._entry(i) for i in self.tree.selectedItems()) if e]

    def _selected_address(self):
        e = self._entry(self.tree.currentItem())
        return self.engine.address(e) if e and self.engine and e.kind not in ("group", "unsupported_script") else None

    def _tree_changed(self, item, col):
        if col != 0:
            return
        e = self._entry(item)
        if not e:
            return
        want = item.checkState(0) == Qt.Checked
        if want == e.active:
            return
        if not self.engine:
            self.tree.blockSignals(True)
            item.setCheckState(0, Qt.Unchecked)
            self.tree.blockSignals(False)
            return error(self, "Select a process first.")
        from dft.re.cheat import CheatError
        try:
            self.engine.set_active(e, want)
            if e.kind == "patch":
                _audit(self.state, "memedit.patch", {"pid": self.proc.pid, "entry": e.description, "enabled": want})
        except (CheatError, OSError) as ex:
            error(self, str(ex))
        QTimer.singleShot(0, self.rebuild)       # never delete items inside their own signal

    def _tree_double(self, item, col):
        e = self._entry(item)
        if not e:
            return
        if col == 1:
            t, ok = QInputDialog.getText(self, "Description", "Description:", text=e.description)
            if ok:
                e.description = t.strip() or e.description
                QTimer.singleShot(0, self.rebuild)       # never delete items inside their own signal
        elif col == 2 and e.kind in ("address", "pointer"):
            self.edit_entry(e)
        elif col == 3 and e.kind in ("address", "pointer"):
            t, ok = QInputDialog.getItem(self, "Type", "Value type:", VALUE_TYPES, VALUE_TYPES.index(e.vtype), False)
            if ok:
                e.vtype = t
                QTimer.singleShot(0, self.rebuild)       # never delete items inside their own signal
        elif col == 4:
            self.change_values([e])
        elif col == 5:
            self.edit_hotkeys(e)
        elif col == 0 and e.kind == "unsupported_script":
            self._show_script(e)

    def _tree_menu(self, pos):
        it = self.tree.itemAt(pos)
        e = self._entry(it)
        sel = self._selected_entries()
        m = QMenu(self)
        if e:
            if e.kind in ("address", "pointer"):
                m.addAction("Change value…", lambda: self.change_values(sel or [e]))
                m.addAction("Change address / pointer / type…", lambda: self.edit_entry(e))
                fm = m.addMenu("Freeze mode")
                for k, label in FREEZE_LABELS.items():
                    a = fm.addAction(label, lambda k=k: self._set_freeze_mode(sel or [e], k))
                    a.setCheckable(True)
                    a.setChecked(e.freeze_mode == k)
                a = m.addAction("Show as hexadecimal", lambda: self._toggle_hex(sel or [e]))
                a.setCheckable(True)
                a.setChecked(e.show_hex)
            m.addAction("Change description…", lambda: self._tree_double(it, 1))
            m.addAction("Set hotkeys…", lambda: self.edit_hotkeys(e))
            cm = m.addMenu("Color")
            for name, c in (("Default", ""), ("Red", "#ef4444"), ("Green", "#22c55e"), ("Blue", "#60a5fa"), ("Yellow", "#eab308"),
                            ("Purple", "#a78bfa")):
                cm.addAction(name, lambda c=c: self._set_color(sel or [e], c))
            m.addSeparator()
            if e.kind in ("address", "pointer") and self.engine:
                a = self.engine.address(e)
                if a is not None:
                    m.addAction("Browse this memory region", lambda: self.memory_view(a))
                    m.addAction("Find out what writes to this address", lambda: self.watch(a, "write", e.vtype))
                    m.addAction("Find out what accesses this address", lambda: self.watch(a, "access", e.vtype))
                    m.addAction("Pointer scan for this address", lambda: self.pointer_scan(a, e.vtype))
                    m.addAction("Find base address (survives restarts)…", lambda: self.find_base(a, e.vtype, e))
                    m.addAction("Dissect structure here…", lambda: self.dissect(e))
                    m.addAction("Copy address", lambda: self._clip(f"{a:X}"))
                    m.addAction("Copy as expression", lambda: self._clip(self._entry_expr(e)))
                    m.addSeparator()
            if e.kind == "patch" and self.engine:
                a = self.engine.address(e)
                if a is not None:
                    m.addAction("Show in memory viewer", lambda: self.memory_view(a))
            if e.kind == "unsupported_script":
                m.addAction("View script text", lambda: self._show_script(e))
            groups = [g for g, _ in self.table.walk() if g.kind == "group" and g.id != e.id]
            if groups:
                mg = m.addMenu("Move into group")
                for g in groups:
                    mg.addAction(g.description, lambda g=g: self._move(sel or [e], g))
            if self.table.parent_of(e.id):
                m.addAction("Move out of group", lambda: self._move(sel or [e], None))
            m.addAction("Move up", lambda: self._shift(e, -1))
            m.addAction("Move down", lambda: self._shift(e, 1))
            m.addAction("Duplicate", lambda: self._duplicate(e))
            m.addAction("Delete", self.delete_selected)
            m.addSeparator()
        m.addAction("Add address manually…", self.add_manual)
        m.addAction("Add group", self.add_group)
        m.addAction("Add code patch…", self.add_patch_dialog)
        m.exec(self.tree.viewport().mapToGlobal(pos))

    def _show_script(self, e):
        d = QDialog(self)
        d.setWindowTitle(f"Cheat Engine script - {e.description}")
        d.resize(700, 500)
        lay = QVBoxLayout(d)
        lay.addWidget(QLabel("Imported for reference. DFT does not execute Cheat Engine auto-assembler or Lua scripts; "
                             "simple byte patches can be recreated with 'Add code patch'."))
        t = QPlainTextEdit(e.script)
        t.setReadOnly(True)
        t.setFont(mono())
        lay.addWidget(t)
        d.exec()

    # ------------------------------------------------------------------ table edits
    def add_manual(self):
        d = EntryDialog(self, self)
        if d.exec():
            self.table.entries.append(d.entry)
            self.rebuild()

    def add_group(self):
        from dft.re.cheat import Entry
        t, ok = QInputDialog.getText(self, "Add group", "Group name:")
        if ok and t.strip():
            self.table.entries.append(Entry(t.strip(), "group"))
            self.rebuild()

    def edit_entry(self, e):
        if EntryDialog(self, self, e).exec():
            if self.engine:
                self.engine.r.refresh()
            self.rebuild()

    def change_values(self, entries):
        entries = [e for e in entries if e.kind in ("address", "pointer")]
        if not entries or not self.engine:
            return
        cur = self.engine.format(entries[0], self.engine.read(entries[0]))
        t, ok = QInputDialog.getText(self, "Change value", f"New value for {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}:",
                                     text=cur)
        if not ok:
            return
        from dft.re.cheat import CheatError
        for e in entries:
            try:
                self.engine.write(e, t)
                _audit(self.state, "memedit.write", {"pid": self.proc.pid, "entry": e.description, "value": t})
            except (CheatError, ValueError, OSError) as ex:
                error(self, f"{e.description}: {ex}")
                break
        self._view_tick(force=True)

    def edit_hotkeys(self, e):
        if HotkeyDialog(self, e).exec():
            self.rebuild()
            if self.portal:
                self.enable_portal()

    def _set_freeze_mode(self, entries, k):
        for e in entries:
            e.freeze_mode = k
        self.rebuild()

    def _toggle_hex(self, entries):
        for e in entries:
            if e.active and e.frozen_value:
                try:
                    v = self.engine.parse(e, e.frozen_value) if self.engine else None
                except ValueError:
                    v = None
                e.show_hex = not e.show_hex
                if v is not None:
                    e.frozen_value = str(v) if e.show_hex else self.engine.format(e, v)
            else:
                e.show_hex = not e.show_hex
        self.rebuild()

    def _set_color(self, entries, c):
        for e in entries:
            e.color = c
        self.rebuild()

    def _move(self, entries, group):
        for e in entries:
            if group is not None and (e.id == group.id or any(x.id == group.id for x, _ in self.table.walk(e.children))):
                continue
            self.table.remove(e.id)
            (group.children if group else self.table.entries).append(e)
        self.rebuild()

    def _shift(self, e, d):
        p = self.table.parent_of(e.id)
        lst = p.children if p else self.table.entries
        i = lst.index(e)
        j = max(0, min(len(lst) - 1, i + d))
        lst[i], lst[j] = lst[j], lst[i]
        self.rebuild()

    def _duplicate(self, e):
        import uuid
        from copy import deepcopy
        c = deepcopy(e)
        for x, _ in self.table.walk([c]):
            x.id = uuid.uuid4().hex[:10]
            x.active = False
        p = self.table.parent_of(e.id)
        (p.children if p else self.table.entries).append(c)
        self.rebuild()

    def delete_selected(self):
        sel = self._selected_entries()
        if not sel or not confirm(self, "Delete", f"Delete {len(sel)} entr{'y' if len(sel) == 1 else 'ies'}?"):
            return
        for e in sel:
            if e.kind == "patch" and e.active and self.engine:
                try:
                    self.engine.set_active(e, False)
                except Exception:
                    pass
            self.table.remove(e.id)
        self.rebuild()

    # ------------------------------------------------------------------ code patches
    def add_patch(self, va: int, new: bytes, orig: bytes, desc: str):
        from dft.re.cheat import CheatError, Entry
        if not self.engine:
            return error(self, "Select a process first.")
        e = Entry(desc, "patch", self.fmt_addr(va), patch_bytes=new.hex(" "), original_bytes=orig.hex(" "))
        e.address = self._expr(va)
        self.table.entries.append(e)
        try:
            self.engine.set_active(e, True)
            _audit(self.state, "memedit.patch", {"pid": self.proc.pid, "entry": desc, "address": hex(va), "bytes": new.hex()})
            self.notify(f"Code patch '{desc}' added and enabled: untick it in the table to restore the original bytes")
        except (CheatError, OSError) as ex:
            error(self, str(ex))
        self.rebuild()

    def _expr(self, va: int) -> str:
        for m in self.mods:
            if m.base <= va < m.end:
                return f'"{m.name}"+{va - m.base:X}'
        return f"{va:X}"

    def add_patch_dialog(self):
        if not self.engine:
            return error(self, "Select a process first.")
        d = QDialog(self)
        d.setWindowTitle("Add code patch")
        f = QFormLayout(d)
        desc = QLineEdit("Code patch")
        addr = QLineEdit()
        addr.setPlaceholderText('address or expression, e.g. "game.exe"+1A2B')
        aob = QLineEdit()
        aob.setPlaceholderText("or: unique byte pattern to find it, e.g. 29 50 ?? 8B (survives game updates better)")
        aob_mod = QLineEdit()
        aob_mod.setPlaceholderText("module to search, e.g. game.exe")
        aob_off = QSpinBox()
        aob_off.setRange(-4096, 4096)
        new = QLineEdit()
        new.setPlaceholderText("new bytes (hex), e.g. 90 90 90")
        f.addRow("Description", desc)
        f.addRow("Address", addr)
        f.addRow("Byte pattern", aob)
        f.addRow("Pattern module", aob_mod)
        f.addRow("Offset from pattern", aob_off)
        f.addRow("New bytes", new)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(d.accept)
        bb.rejected.connect(d.reject)
        f.addRow(bb)
        if not d.exec():
            return
        from dft.re.cheat import CheatError, Entry
        try:
            nb = bytes.fromhex(new.text().replace(" ", ""))
            if not nb:
                raise ValueError("enter the new bytes")
        except ValueError as ex:
            return error(self, str(ex))
        e = Entry(desc.text().strip() or "Code patch", "patch", addr.text().strip(), patch_bytes=nb.hex(" "), aob=aob.text().strip(),
                  aob_module=aob_mod.text().strip(), aob_offset=aob_off.value())
        if not e.address and not e.aob:
            return error(self, "Enter an address or a byte pattern.")
        try:
            a = self.engine.r.resolve(e)
            e.original_bytes = (self.proc.read(a, len(nb)) or b"").hex(" ")
        except CheatError as ex:
            return error(self, str(ex))
        self.table.entries.append(e)
        self.rebuild()

    # ------------------------------------------------------------------ tools
    def memory_view(self, address: int):
        if not self.engine:
            return error(self, "Select a process first.")
        MemoryViewer(self, address).show()

    def watch(self, address: int, mode: str, vtype: str):
        if not self.engine:
            return error(self, "Select a process first.")
        from dft.re.memscan import TYPES
        import numpy as np
        size = np.dtype(TYPES[vtype]).itemsize if vtype in TYPES else 4
        size = size if size in (1, 2, 4, 8) else 4
        if address % size:
            size = 1
        WatchDialog(self, address, size, mode).show()

    def pointer_scan(self, address: int = 0, vtype: str = "int32"):
        if not self.engine:
            return error(self, "Select a process first.")
        PointerScanDialog(self, address, vtype).show()

    def find_base(self, address: int, vtype: str = "int32", entry=None):
        if not self.engine:
            return error(self, "Select a process first.")
        BaseFinderDialog(self, address, vtype, entry).show()

    def find_base_selected(self):
        e = self._entry(self.tree.currentItem())
        if not e or e.kind not in ("address", "pointer"):
            r = self.results.current_row() if self.scanner else None
            if r:
                return self.find_base(r["_a"], self.scanner.vtype)
            return error(self, "Select a value in the cheat table (or a scan result) first.")
        a = self.engine.address(e) if self.engine else None
        if a is None:
            return error(self, "This entry's address cannot be resolved right now.")
        self.find_base(a, e.vtype, e)

    def dissect(self, e):
        offs = [int(o, 16) if isinstance(o, str) else int(o) for o in e.offsets] if e.kind == "pointer" else []
        StructureDialog(self, e.address, offs, e.vtype, e.description).show()

    def dissect_selected(self):
        if not self.engine:
            return error(self, "Select a process first.")
        e = self._entry(self.tree.currentItem())
        if e and e.kind in ("address", "pointer"):
            return self.dissect(e)
        r = self.results.current_row() if self.scanner else None
        if r:
            return StructureDialog(self, self._expr(r["_a"]), [], self.scanner.vtype).show()
        error(self, "Select a value in the cheat table (or a scan result) first.")

    def _entry_expr(self, e) -> str:
        if e.kind != "pointer":
            return e.address
        expr = e.address
        for o in e.offsets:
            expr = f"[{expr}]+{o}"
        return expr

    def _clip(self, text):
        from PySide6.QtWidgets import QApplication
        QApplication.clipboard().setText(text)
        self.notify(f"Copied {text}")

    def _copy_selected(self):
        sel = [e for e in self._selected_entries() if e.kind in ("address", "pointer")]
        if sel:
            self._clip("\n".join(self._entry_expr(e) for e in sel))

    def _toggle_selected(self):
        from dft.re.cheat import CheatError
        if not self.engine:
            return
        for e in self._selected_entries():
            if e.kind == "unsupported_script":
                continue
            try:
                self.engine.set_active(e, not e.active)
            except (CheatError, OSError) as ex:
                self.notify(f"{e.description}: {ex}")
        self.rebuild()

    # ------------------------------------------------------------------ restart / re-attach / auto-save
    def restart_program(self):
        if not self.last_argv:
            return error(self, "Restart works for programs started with Select process → Start program….")
        if self.proc and os.path.exists(f"/proc/{self.proc.pid}") and not confirm(
                self, "Restart program", "Close the running program and start it again? Unsaved progress in it is lost."):
            return
        for p in self.children_procs:
            if p.poll() is None and (not self.proc or p.pid == self.proc.pid):
                p.terminate()
                try:
                    p.wait(5)
                except Exception:
                    p.kill()
        from dft.re.memscan import start_program
        try:
            p = start_program(self.last_argv)
        except OSError as e:
            return error(self, str(e))
        self.children_procs.append(p)
        _audit(self.state, "memedit.program_started", {"argv": " ".join(self.last_argv), "pid": p.pid, "restart": True})
        QTimer.singleShot(700, lambda: self.attach(p.pid, quiet=True) or self.notify("Program restarted; attach when ready"))

    def _try_reattach(self):
        from dft.re.memscan import list_processes
        dead = {p.pid for p in self.children_procs if p.poll() is not None}
        for p in sorted(list_processes(), key=lambda p: -p["pid"]):
            if p["name"] == self.last_comm and p["user_owned"] and p["pid"] not in dead:
                if self.attach(p["pid"], quiet=True):
                    return

    def _table_store(self, name: str) -> Path:
        from dft.core.config import data_home
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:80] or "table"
        d = data_home() / "memedit" / "tables"
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{safe}.dftct"

    def _autosave(self):
        if not self.autosave.isChecked() or not self.table.process or not self.table.entries:
            return
        try:
            self.table.save(self._table_store(self.table.process))
        except OSError:
            pass

    def _autoload(self, name: str):
        from dft.re.cheat import CheatError, CheatTable
        p = self._table_store(name)
        if self.table.entries or not p.exists():
            return
        try:
            t = CheatTable.load(p)
        except (CheatError, OSError, ValueError):
            return
        for e, _ in t.walk():
            e.active = False                    # never apply freezes/patches from a previous session by itself
        self.table = t
        self.notify(f"Loaded your saved table for {name} ({sum(1 for _ in t.walk())} entries)")

    # ------------------------------------------------------------------ files
    def open_table(self):
        p, _ = QFileDialog.getOpenFileName(self, "Open cheat table", str(Path.home()), TABLE_FILTER)
        if not p:
            return
        from dft.re.cheat import CheatError, CheatTable
        try:
            t = CheatTable.load(p)
        except (CheatError, OSError, ValueError) as e:
            return error(self, f"Cannot open table: {e}")
        if self.engine:
            for e, _ in self.table.walk():
                if e.kind == "patch" and e.active:
                    try:
                        self.engine.set_active(e, False)
                    except Exception:
                        pass
        for e, _ in t.walk():
            e.active = False                                  # never auto-apply a loaded table
        t.ptr_size = self.table.ptr_size if self.proc else t.ptr_size
        self.table = t
        self.table_path = p if p.lower().endswith(".dftct") else None
        if self.proc:
            from dft.re.cheat import CheatEngine
            self.engine = CheatEngine(self.proc, self.table)
        n = sum(1 for _ in t.walk())
        scripts = sum(1 for e, _ in t.walk() if e.kind == "unsupported_script")
        self.notify(f"Loaded {n} entries" + (f" ({scripts} Cheat Engine scripts kept as text only)" if scripts else ""))
        self.rebuild()

    def save_table(self):
        p, _ = QFileDialog.getSaveFileName(self, "Save cheat table", self.table_path or str(Path.home() / f"{self.table.process or 'table'}.dftct"),
                                           "DFT cheat tables (*.dftct)")
        if not p:
            return
        if not p.lower().endswith(".dftct"):
            p += ".dftct"
        self.table.save(p)
        self.table_path = p
        self.notify(f"Table saved: {p}")

    def export_ct(self):
        from dft.re.cheat import export_ct
        p, _ = QFileDialog.getSaveFileName(self, "Export Cheat Engine table", str(Path.home() / f"{self.table.process or 'table'}.CT"),
                                           "Cheat Engine tables (*.CT)")
        if p:
            Path(p).write_text(export_ct(self.table), encoding="utf-8")
            self.notify(f"Exported: {p}")

    # ------------------------------------------------------------------ hotkeys
    def _all_hotkeys(self):
        return [(e, h) for e, _ in self.table.walk() for h in e.hotkeys]

    def _register_hotkeys(self):
        for s in self.shortcuts:
            s.setEnabled(False)
            s.deleteLater()
        self.shortcuts = []
        for e, h in self._all_hotkeys():
            s = QShortcut(QKeySequence(h.keys), self.main)          # survives moving the page between windows
            s.setContext(Qt.ApplicationShortcut)
            s.activated.connect(lambda eid=e.id, hid=h.id: self._run_hotkey(eid, hid))
            self.shortcuts.append(s)

    def _hotkey_fired(self, sid: str):
        eid, _, hid = sid.partition(":")
        self._run_hotkey(eid, hid)

    def _run_hotkey(self, eid, hid):
        e = self.table.find(eid)
        h = next((x for x in e.hotkeys if x.id == hid), None) if e else None
        if not e or not h or not self.engine:
            return
        from dft.re.cheat import CheatError
        try:
            msg = self.engine.hotkey(e, h)
            self.notify(f"[{h.keys}] {msg}")
        except (CheatError, ValueError, OSError) as ex:
            self.notify(f"[{h.keys}] {e.description}: {ex}")
        self.rebuild()

    def enable_portal(self):
        from dft.re.hotkeys import PortalHotkeys, available
        ok, why = available()
        if not ok:
            return error(self, why)
        hks = self._all_hotkeys()
        if not hks:
            return error(self, "Add hotkeys to table entries first (right-click an entry → Set hotkeys…).")
        if self.portal is None:
            self.portal = PortalHotkeys(self.bridge.activated.emit, self.bridge.status.emit)
            self.portal.start()
        self.portal.bind([(f"{e.id}:{h.id}", f"{e.description}: {ACTION_LABELS.get(h.action, h.action)} {h.value}".strip(), h.keys)
                          for e, h in hks])
        self.hk_label.setText("Hotkeys: waiting for the desktop's confirmation dialog…")

    def _portal_status(self, msg):
        self.hk_label.setText(f"Hotkeys: {msg}")

    def closeEvent(self, e):
        self._autosave()
        if self.portal:
            self.portal.close()
        for p in self.children_procs:
            if p.poll() is None:
                p.terminate()
        super().closeEvent(e)
