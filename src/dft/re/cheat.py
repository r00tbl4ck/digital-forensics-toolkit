"""Cheat table engine: address expressions, pointers, freezing, code patches, hotkey actions,
saving/loading (.dftct JSON) and Cheat Engine .CT import/export.

Works on any :class:`dft.re.memscan.ProcessMemory`. Address expressions follow
Cheat Engine's syntax: hexadecimal numbers, module names (``game.exe``,
``"libfoo.so"``), ``+``/``-`` and ``[...]`` to read a pointer, e.g.
``[[game.exe+1A2B0]+10]+8``.
"""
from __future__ import annotations

import json
import re
import struct
import uuid
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path

from dft.re.memscan import TEXT_TYPES, TYPES, decode, encode, find_module, modules

FORMAT = "dft-cheat-table"
VERSION = 1
FREEZE_MODES = ("set", "allow_increase", "allow_decrease")
HOTKEY_ACTIONS = ("toggle", "activate", "deactivate", "set", "increase", "decrease")


class CheatError(Exception):
    pass


# ---------------------------------------------------------------- data model
@dataclass
class Hotkey:
    keys: str                      # Qt key sequence text, e.g. "Ctrl+Shift+H" or "F5"
    action: str = "toggle"         # see HOTKEY_ACTIONS
    value: str = ""                # for set / increase / decrease
    description: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])


@dataclass
class Entry:
    description: str = "No description"
    kind: str = "address"          # address / pointer / group / patch / unsupported_script
    address: str = ""              # expression; for pointers the base
    offsets: list[str] = field(default_factory=list)   # pointer offsets, first applied first (hex text)
    vtype: str = "int32"
    length: int = 16               # strings / byte arrays
    active: bool = False           # frozen (address/pointer) or enabled (patch)
    frozen_value: str = ""
    freeze_mode: str = "set"
    show_hex: bool = False
    color: str = ""
    hotkeys: list[Hotkey] = field(default_factory=list)
    children: list["Entry"] = field(default_factory=list)
    # code patches
    patch_bytes: str = ""          # hex bytes written when enabled
    original_bytes: str = ""       # bytes found at the address when the patch was created (verified before writing)
    aob: str = ""                  # optional: locate the address by unique byte pattern (?? wildcards) in aob_module
    aob_module: str = ""
    aob_offset: int = 0
    script: str = ""               # imported Cheat Engine script text (not executed)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:10])

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    @staticmethod
    def from_dict(d: dict) -> "Entry":
        d = dict(d)
        d["hotkeys"] = [Hotkey(**h) for h in d.get("hotkeys", [])]
        d["children"] = [Entry.from_dict(c) for c in d.get("children", [])]
        known = {f for f in Entry.__dataclass_fields__}
        return Entry(**{k: v for k, v in d.items() if k in known})


@dataclass
class CheatTable:
    entries: list[Entry] = field(default_factory=list)
    process: str = ""              # name of the process the table was made for
    ptr_size: int = 8
    notes: str = ""

    def walk(self, items=None, parent=None):
        for e in (self.entries if items is None else items):
            yield e, parent
            yield from self.walk(e.children, e)

    def find(self, eid: str) -> Entry | None:
        return next((e for e, _ in self.walk() if e.id == eid), None)

    def parent_of(self, eid: str) -> Entry | None:
        return next((p for e, p in self.walk() if e.id == eid), None)

    def remove(self, eid: str) -> None:
        p = self.parent_of(eid)
        lst = p.children if p else self.entries
        lst[:] = [e for e in lst if e.id != eid]

    # ---- persistence
    def to_json(self) -> str:
        return json.dumps({"format": FORMAT, "version": VERSION, "process": self.process, "ptr_size": self.ptr_size,
                           "notes": self.notes, "entries": [e.to_dict() for e in self.entries]}, indent=2)

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json())

    @staticmethod
    def from_json(text: str) -> "CheatTable":
        d = json.loads(text)
        if d.get("format") != FORMAT:
            raise CheatError("not a DFT cheat table")
        return CheatTable([Entry.from_dict(e) for e in d.get("entries", [])], d.get("process", ""), int(d.get("ptr_size", 8)),
                          d.get("notes", ""))

    @staticmethod
    def load(path: str | Path) -> "CheatTable":
        p = Path(path)
        text = p.read_text(encoding="utf-8", errors="replace")
        if p.suffix.lower() == ".ct" or text.lstrip().startswith("<"):
            return import_ct(text)
        return CheatTable.from_json(text)


# ---------------------------------------------------------------- address expressions
def _tokens(expr: str) -> list[tuple[str, str]]:
    out, i = [], 0
    expr = expr.strip()
    while i < len(expr):
        if expr[i].isspace():
            i += 1
            continue
        c = expr[i]
        if c in "[]":
            out.append(("br", c))
            i += 1
        elif c in "+-":
            out.append(("op", c))
            i += 1
        elif c == '"':
            j = expr.index('"', i + 1)
            out.append(("mod", expr[i + 1:j]))
            i = j + 1
        else:
            j = i
            while j < len(expr) and expr[j] not in "[]+-" and not expr[j].isspace():
                j += 1
            while j < len(expr) and expr[j] == "-" and j + 1 < len(expr) and not re.match(r"[0-9A-Fa-f]", expr[j + 1]):
                j += 1                                         # module names may contain '-' (e.g. libfoo-1.so)
                while j < len(expr) and expr[j] not in "[]+-" and not expr[j].isspace():
                    j += 1
            out.append(("word", expr[i:j]))
            i = j
    return out


class Resolver:
    """Evaluates address expressions against a live process."""

    def __init__(self, proc, ptr_size: int = 8):
        self.proc = proc
        self.ptr_size = ptr_size
        self._mods: dict[str, int] | None = None

    def refresh(self):
        self._mods = None

    def module_base(self, name: str) -> int:
        if self._mods is None:
            self._mods = {}
            for m in modules(self.proc):
                self._mods.setdefault(m.name.lower(), m.base)
        b = self._mods.get(name.lower())
        if b is None:
            m = find_module(self.proc, name)
            if not m:
                raise CheatError(f"module '{name}' is not loaded in this process")
            b = m.base
        return b

    def read_ptr(self, addr: int) -> int:
        data = self.proc.read(addr, self.ptr_size)
        if not data or len(data) != self.ptr_size:
            raise CheatError(f"cannot read pointer at 0x{addr:x}")
        return int.from_bytes(data, "little")

    def eval(self, expr: str) -> int:
        toks = _tokens(expr)
        if not toks:
            raise CheatError("empty address")
        pos = 0

        def term():
            nonlocal pos
            if pos >= len(toks):
                raise CheatError(f"incomplete address '{expr}'")
            kind, val = toks[pos]
            pos += 1
            if kind == "br" and val == "[":
                v = expression()
                if pos >= len(toks) or toks[pos] != ("br", "]"):
                    raise CheatError(f"missing ']' in '{expr}'")
                pos += 1
                return self.read_ptr(v)
            if kind == "mod":
                return self.module_base(val)
            if kind == "word":
                w = val[2:] if val.lower().startswith("0x") else val
                if re.fullmatch(r"[0-9A-Fa-f]+", w):
                    return int(w, 16)
                return self.module_base(val)
            if kind == "op" and val == "-":
                return -term()
            raise CheatError(f"unexpected '{val}' in '{expr}'")

        def expression():
            nonlocal pos
            v = term()
            while pos < len(toks) and toks[pos][0] == "op":
                op = toks[pos][1]
                pos += 1
                v = v + term() if op == "+" else v - term()
            return v

        v = expression()
        if pos != len(toks):
            raise CheatError(f"unexpected '{toks[pos][1]}' in '{expr}'")
        return v & ((1 << 64) - 1)

    def resolve(self, e: Entry) -> int:
        if e.kind == "patch" and e.aob:
            return self.aob_address(e)
        base = self.eval(e.address)
        if e.kind != "pointer" or not e.offsets:
            return base
        addr = self.read_ptr(base)
        for i, off in enumerate(e.offsets):
            o = int(off, 16) if isinstance(off, str) else int(off)
            if i < len(e.offsets) - 1:
                addr = self.read_ptr(addr + o)
            else:
                addr = addr + o
        return addr

    def aob_address(self, e: Entry) -> int:
        from dft.re.memscan import _pattern
        mods = [m for m in modules(self.proc) if not e.aob_module or m.name.lower() == e.aob_module.lower()]
        rx = _pattern("bytes", e.aob, False)
        hits = []
        for m in mods:
            for r in self.proc.regions():
                if r.start >= m.base and r.end <= m.end and "r" in r.perms:
                    data = self.proc.read(r.start, r.size) or b""
                    hits += [r.start + x.start() for x in rx.finditer(data)]
            if len(hits) > 1:
                break
        if len(hits) != 1:
            raise CheatError(f"byte pattern found {len(hits)} times (must be unique)")
        return hits[0] + int(e.aob_offset)


def process_ptr_size(proc) -> int:
    """8 or 4: from the main executable, or from a Windows .exe image mapped by Wine/Proton."""
    try:
        exe = Path(f"/proc/{proc.pid}/exe").resolve()
        with open(exe, "rb") as fh:
            hdr = fh.read(5)
        elf_bits = 8 if hdr[:4] == b"\x7fELF" and hdr[4] == 2 else 4 if hdr[:4] == b"\x7fELF" else None
    except OSError:
        elf_bits = None
    for m in modules(proc):
        if m.name.lower().endswith(".exe"):
            mz = proc.read(m.base, 0x400) or b""
            if mz[:2] == b"MZ" and len(mz) >= 0x40:
                pe = struct.unpack_from("<I", mz, 0x3C)[0]
                if pe + 6 <= len(mz) and mz[pe:pe + 4] == b"PE\x00\x00":
                    return 8 if struct.unpack_from("<H", mz, pe + 4)[0] in (0x8664, 0xAA64) else 4
    return elf_bits or 8


# ---------------------------------------------------------------- engine
class CheatEngine:
    """Reads, writes, freezes and patches the entries of a table in one process."""

    def __init__(self, proc, table: CheatTable):
        self.proc = proc
        self.table = table
        self.r = Resolver(proc, table.ptr_size)
        self.errors: dict[str, str] = {}

    def size_of(self, e: Entry) -> int:
        if e.vtype in TYPES:
            import numpy as np
            return np.dtype(TYPES[e.vtype]).itemsize
        return max(1, int(e.length))

    def address(self, e: Entry) -> int | None:
        try:
            a = self.r.resolve(e)
            self.errors.pop(e.id, None)
            return a
        except CheatError as exc:
            self.errors[e.id] = str(exc)
            return None

    def read(self, e: Entry):
        if e.kind in ("group", "unsupported_script"):
            return None
        a = self.address(e)
        if a is None:
            return None
        if e.kind == "patch":
            n = len(bytes.fromhex(e.patch_bytes or ""))
            data = self.proc.read(a, n)
            return data.hex(" ") if data else None
        data = self.proc.read(a, self.size_of(e))
        if not data:
            return None
        v = decode(e.vtype, data)
        if e.vtype == "string":
            v = v.split("\x00", 1)[0]
        return v

    def format(self, e: Entry, v) -> str:
        if v is None:
            return "??"
        if e.show_hex and isinstance(v, int):
            return f"{v & ((1 << (8 * self.size_of(e))) - 1):X}"
        if isinstance(v, float):
            return f"{v:.6g}"
        return str(v)

    def parse(self, e: Entry, text: str):
        text = str(text).strip()
        if e.vtype in TEXT_TYPES:
            return text
        if e.vtype in ("float", "double"):
            return float(text)
        if e.show_hex or text.lower().startswith("0x"):
            return int(text[2:] if text.lower().startswith("0x") else text, 16)
        return int(text, 0) if text.lower().startswith(("0b", "0o")) else int(float(text)) if "." in text else int(text)

    def write(self, e: Entry, text) -> None:
        a = self.address(e)
        if a is None:
            raise CheatError(self.errors.get(e.id, "address cannot be resolved"))
        v = self.parse(e, text)
        data = encode(e.vtype, v)
        if e.vtype == "string":
            data = data[:e.length] + (b"\x00" if len(data) < e.length else b"")
        self.proc.write(a, data)
        if e.active:
            e.frozen_value = self.format(e, self.parse(e, text))

    def set_active(self, e: Entry, on: bool) -> None:
        if e.kind == "group":
            e.active = on
            for c in e.children:
                if c.kind != "unsupported_script":
                    self.set_active(c, on)
            return
        if e.kind == "unsupported_script":
            raise CheatError("Cheat Engine auto-assembler/Lua scripts are imported for reference only and cannot be executed")
        if e.kind == "patch":
            return self._patch(e, on)
        if on:
            v = self.read(e)
            if v is None:
                raise CheatError(self.errors.get(e.id, "cannot read value"))
            e.frozen_value = self.format(e, v) if not e.show_hex else str(v)
        e.active = on

    def _patch(self, e: Entry, on: bool) -> None:
        a = self.address(e)
        if a is None:
            raise CheatError(self.errors.get(e.id, "address cannot be resolved"))
        new = bytes.fromhex(e.patch_bytes)
        cur = self.proc.read(a, len(new)) or b""
        if on:
            if e.original_bytes and cur != bytes.fromhex(e.original_bytes) and cur != new:
                raise CheatError(f"bytes at 0x{a:x} are {cur.hex(' ')}, expected {e.original_bytes}: wrong game version or address")
            if not e.original_bytes:
                e.original_bytes = cur.hex(" ")
            self.proc.write(a, new)
        else:
            if e.original_bytes:
                self.proc.write(a, bytes.fromhex(e.original_bytes))
        e.active = on

    def tick(self) -> None:
        """Re-apply frozen values (call ~10x per second)."""
        for e, _ in self.table.walk():
            if not e.active or e.kind not in ("address", "pointer") or e.frozen_value == "":
                continue
            try:
                want = self.parse(e, e.frozen_value) if not e.show_hex else int(e.frozen_value)
                if e.freeze_mode != "set" and e.vtype in TYPES:
                    cur = self.read(e)
                    if cur is None:
                        continue
                    if e.freeze_mode == "allow_increase" and cur > want or e.freeze_mode == "allow_decrease" and cur < want:
                        e.frozen_value = self.format(e, cur) if not e.show_hex else str(cur)
                        continue
                a = self.address(e)
                if a is None:
                    continue
                data = encode(e.vtype, want)
                if self.proc.read(a, len(data)) != data:
                    self.proc.write(a, data)
            except (CheatError, ValueError, OSError) as exc:
                self.errors[e.id] = str(exc)

    def hotkey(self, e: Entry, hk: Hotkey) -> str:
        """Run one hotkey action; returns a short description of what happened."""
        if hk.action == "toggle":
            self.set_active(e, not e.active)
            return f"{e.description}: {'on' if e.active else 'off'}"
        if hk.action in ("activate", "deactivate"):
            self.set_active(e, hk.action == "activate")
            return f"{e.description}: {'on' if e.active else 'off'}"
        if hk.action == "set":
            self.write(e, hk.value)
            return f"{e.description} = {hk.value}"
        if hk.action in ("increase", "decrease"):
            cur = self.read(e)
            if cur is None or not isinstance(cur, (int, float)):
                raise CheatError("value is not numeric")
            step = self.parse(e, hk.value or "1")
            new = cur + step if hk.action == "increase" else cur - step
            self.write(e, self.format(e, new) if not e.show_hex else f"0x{int(new):x}")
            if e.active:
                e.frozen_value = self.format(e, new) if not e.show_hex else str(int(new))
            return f"{e.description} = {self.format(e, new)}"
        raise CheatError(f"unknown hotkey action {hk.action}")


# ---------------------------------------------------------------- Cheat Engine .CT import / export
CE_TYPES = {"Byte": "uint8", "2 Bytes": "int16", "4 Bytes": "int32", "8 Bytes": "int64", "Float": "float", "Double": "double",
            "String": "string", "Array of byte": "bytes", "Binary": "uint8"}
CE_TYPES_REV = {"uint8": "Byte", "int8": "Byte", "int16": "2 Bytes", "uint16": "2 Bytes", "int32": "4 Bytes", "uint32": "4 Bytes",
                "int64": "8 Bytes", "uint64": "8 Bytes", "float": "Float", "double": "Double", "string": "String", "utf16": "String",
                "bytes": "Array of byte"}
CE_ACTIONS = {"Toggle Activation": "toggle", "Activate": "activate", "Deactivate": "deactivate", "Set Value": "set",
              "Increase Value": "increase", "Decrease Value": "decrease", "Toggle Activation Allow Increase": "toggle",
              "Toggle Activation Allow Decrease": "toggle"}
CE_ACTIONS_REV = {"toggle": "Toggle Activation", "activate": "Activate", "deactivate": "Deactivate", "set": "Set Value",
                  "increase": "Increase Value", "decrease": "Decrease Value"}
VK = {16: "Shift", 17: "Ctrl", 18: "Alt", 9: "Tab", 13: "Return", 27: "Esc", 32: "Space", 8: "Backspace", 45: "Ins", 46: "Del",
      36: "Home", 35: "End", 33: "PgUp", 34: "PgDown", 37: "Left", 38: "Up", 39: "Right", 40: "Down", 106: "*", 107: "+", 109: "-",
      110: ".", 111: "/", 186: ";", 187: "=", 188: ",", 189: "-", 190: ".", 191: "/", 192: "`", 219: "[", 220: "\\", 221: "]", 222: "'"}
VK.update({c: chr(c) for c in range(65, 91)})
VK.update({c: chr(c) for c in range(48, 58)})
VK.update({112 + i: f"F{i + 1}" for i in range(24)})
VK.update({96 + i: f"Num+{i}" for i in range(10)})
VK_REV = {v: k for k, v in VK.items() if k not in (189, 190, 191)}
MODS = ("Ctrl", "Shift", "Alt")


def _vk_to_keys(codes: list[int]) -> str:
    names = [VK.get(c, f"0x{c:x}") for c in codes]
    mods = [m for m in MODS if m in names]
    rest = [n for n in names if n not in MODS]
    return "+".join(mods + rest)


def _keys_to_vk(keys: str) -> list[int]:
    out = []
    for part in [p for p in re.split(r"\+(?=.)", keys) if p]:
        p = {"Control": "Ctrl", "Meta": "Ctrl"}.get(part, part)
        if p in VK_REV:
            out.append(VK_REV[p])
        elif len(p) == 1 and p.upper() in VK_REV:
            out.append(VK_REV[p.upper()])
    return out


def _ce_entry(el) -> Entry:
    t = lambda tag, d="": (el.findtext(tag) or d).strip()
    desc = t("Description", "No description").strip('"')
    e = Entry(description=desc, color=t("Color"))
    vt = t("VariableType")
    if el.find("AssemblerScript") is not None or el.find("LuaScript") is not None:
        e.kind, e.script = "unsupported_script", (el.findtext("AssemblerScript") or el.findtext("LuaScript") or "")
    elif t("GroupHeader") == "1" or (not t("Address") and el.find("CheatEntries") is not None):
        e.kind = "group"
    else:
        e.vtype = CE_TYPES.get(vt, "int32")
        if vt == "String" and t("Unicode") == "1":
            e.vtype = "utf16"
        if vt in ("String", "Array of byte"):
            e.length = int(t("Length", "16") or 16)
        e.address = t("Address")
        offs = [o.text.strip() for o in el.findall("Offsets/Offset") if o.text]
        if offs:
            e.kind, e.offsets = "pointer", list(reversed(offs))     # CE stores the LAST offset first
        e.show_hex = t("ShowAsHex") == "1"
    for hk in el.findall("Hotkeys/Hotkey"):
        codes = [int(k.text) for k in hk.findall("Keys/Key") if k.text and k.text.strip().isdigit()]
        e.hotkeys.append(Hotkey(_vk_to_keys(codes), CE_ACTIONS.get((hk.findtext("Action") or "").strip(), "toggle"),
                                (hk.findtext("Value") or "").strip(), (hk.findtext("Description") or "").strip()))
    for c in el.findall("CheatEntries/CheatEntry"):
        e.children.append(_ce_entry(c))
    return e


def import_ct(xml_text: str) -> CheatTable:
    try:
        root = ET.fromstring(xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text)
    except ET.ParseError as exc:
        raise CheatError(f"not a valid Cheat Engine table: {exc}") from None
    if root.tag != "CheatTable":
        raise CheatError("not a Cheat Engine table (root element is not <CheatTable>)")
    entries = [_ce_entry(c) for c in root.findall("CheatEntries/CheatEntry")]
    tbl = CheatTable(entries, notes="Imported from a Cheat Engine table. Auto-assembler and Lua scripts are kept as text only.")
    return tbl


def export_ct(table: CheatTable) -> str:
    root = ET.Element("CheatTable", CheatEngineTableVersion="45")
    ces = ET.SubElement(root, "CheatEntries")
    counter = [0]

    def add(parent, e: Entry):
        el = ET.SubElement(parent, "CheatEntry")
        ET.SubElement(el, "ID").text = str(counter[0])
        counter[0] += 1
        ET.SubElement(el, "Description").text = f'"{e.description}"'
        if e.kind == "group":
            ET.SubElement(el, "GroupHeader").text = "1"
        elif e.kind == "unsupported_script":
            ET.SubElement(el, "VariableType").text = "Auto Assembler Script"
            ET.SubElement(el, "AssemblerScript").text = e.script
        elif e.kind == "patch":
            addr = e.address or "0"
            orig = e.original_bytes or ""
            script = (f"[ENABLE]\n{addr}:\n  db {e.patch_bytes}\n[DISABLE]\n{addr}:\n  db {orig}\n")
            ET.SubElement(el, "VariableType").text = "Auto Assembler Script"
            ET.SubElement(el, "AssemblerScript").text = script
        else:
            ET.SubElement(el, "VariableType").text = CE_TYPES_REV.get(e.vtype, "4 Bytes")
            if e.vtype in ("string", "utf16", "bytes"):
                ET.SubElement(el, "Length").text = str(e.length)
            if e.vtype == "utf16":
                ET.SubElement(el, "Unicode").text = "1"
            if e.show_hex:
                ET.SubElement(el, "ShowAsHex").text = "1"
            ET.SubElement(el, "Address").text = e.address
            if e.kind == "pointer" and e.offsets:
                offs = ET.SubElement(el, "Offsets")
                for o in reversed(e.offsets):
                    ET.SubElement(offs, "Offset").text = str(o)
        if e.hotkeys:
            hks = ET.SubElement(el, "Hotkeys")
            for h in e.hotkeys:
                hel = ET.SubElement(hks, "Hotkey")
                ET.SubElement(hel, "Action").text = CE_ACTIONS_REV.get(h.action, "Toggle Activation")
                keys = ET.SubElement(hel, "Keys")
                for k in _keys_to_vk(h.keys):
                    ET.SubElement(keys, "Key").text = str(k)
                if h.value:
                    ET.SubElement(hel, "Value").text = h.value
                if h.description:
                    ET.SubElement(hel, "Description").text = h.description
        if e.children:
            sub = ET.SubElement(el, "CheatEntries")
            for c in e.children:
                add(sub, c)
    for e in table.entries:
        add(ces, e)
    ET.indent(root)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")
