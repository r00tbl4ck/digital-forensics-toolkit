"""Binary patching: assemble, NOP, invert or force jumps, edit bytes, and save a patched COPY.

The original file is never written. Patches are kept as a list (VA, file offset,
old bytes, new bytes) that can be reverted individually, applied to an in-memory
:class:`~dft.re.binary.Binary` so the disassembler shows the patched code, and
written to a new file together with a JSON record of every change.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from dft.re.binary import Binary

NOP = {"x86": b"\x90", "x64": b"\x90"}
# short (0x7x) and near (0x0F 0x8x) conditional jumps: inverting flips the low bit of the condition code
JCC_PAIRS = {"je": "jne", "jne": "je", "jz": "jnz", "jnz": "jz", "ja": "jbe", "jbe": "ja", "jae": "jb", "jb": "jae",
             "jg": "jle", "jle": "jg", "jge": "jl", "jl": "jge", "js": "jns", "jns": "js", "jo": "jno", "jno": "jo",
             "jp": "jnp", "jnp": "jp"}


class PatchError(Exception):
    pass


@dataclass
class Patch:
    va: int
    offset: int
    old: bytes
    new: bytes
    note: str = ""

    def row(self) -> dict:
        return {"address": f"0x{self.va:x}", "file_offset": f"0x{self.offset:x}", "old": self.old.hex(" "), "new": self.new.hex(" "),
                "note": self.note}


def available() -> tuple[bool, str]:
    try:
        import keystone  # noqa: F401
        return True, "keystone-engine"
    except ImportError:
        return False, "keystone-engine not installed (pip install keystone-engine): assembly input is disabled, byte patches still work"


class Patcher:
    """Patches on top of one loaded binary. ``binary`` is updated in memory; the file on disk is not touched."""

    def __init__(self, binary: Binary):
        if binary.arch not in NOP:
            raise PatchError(f"patching supports x86 and x64 only (this binary is {binary.arch})")
        self.bin = binary
        self.source = Path(binary.path)
        self.original = self.source.read_bytes()
        self.patches: list[Patch] = []
        self._ks = None

    # ------------------------------------------------------------ helpers
    def _decode(self, va: int):
        import capstone as cs
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if self.bin.arch == "x64" else cs.CS_MODE_32)
        md.detail = False
        code = self.bin.read(va, 16)
        return next(md.disasm(code, va), None)

    def assemble(self, text: str, va: int) -> bytes:
        ok, why = available()
        if not ok:
            raise PatchError(why)
        if self._ks is None:
            from keystone import KS_ARCH_X86, KS_MODE_32, KS_MODE_64, Ks
            self._ks = Ks(KS_ARCH_X86, KS_MODE_64 if self.bin.arch == "x64" else KS_MODE_32)
        from keystone import KsError
        try:
            enc, _ = self._ks.asm(text, va)
        except KsError as exc:
            raise PatchError(f"cannot assemble '{text}': {exc}") from None
        if not enc:
            raise PatchError(f"'{text}' produced no machine code")
        return bytes(enc)

    def plan(self, va: int, new: bytes, pad: bool = True) -> dict:
        """What writing ``new`` at ``va`` would overwrite: whole instructions, remainder NOP-filled."""
        if self.bin.va_to_offset(va) is None:
            raise PatchError(f"0x{va:x} is not backed by file data")
        covered, end = [], va
        while end < va + len(new):
            ins = self._decode(end)
            if ins is None:
                raise PatchError(f"no decodable instruction at 0x{end:x}")
            covered.append(f"{ins.mnemonic} {ins.op_str}".strip())
            end += ins.size
        data = new + (NOP[self.bin.arch] * (end - va - len(new)) if pad else b"")
        if self.bin.va_to_offset(va + len(data) - 1) is None:
            raise PatchError("patch runs past the end of the file-backed section")
        return {"va": va, "new": data, "old": self.bin.read(va, len(data)), "overwrites": covered}

    # ------------------------------------------------------------ operations
    def apply(self, va: int, new: bytes, note: str = "", pad: bool = True) -> Patch:
        p = self.plan(va, new, pad)
        new = p["new"]
        for q in self.patches:                     # overlapping patches would make revert ambiguous
            if va < q.va + len(q.new) and q.va < va + len(new):
                raise PatchError(f"overlaps the patch at 0x{q.va:x}: revert that one first")
        off = self.bin.va_to_offset(va)
        patch = Patch(va, off, bytes(self.original[off:off + len(new)]), new, note)
        if patch.old == new:
            raise PatchError("the new bytes are identical to the current bytes")
        self.patches.append(patch)
        self._write(va, new)
        return patch

    def assemble_at(self, va: int, text: str) -> Patch:
        return self.apply(va, self.assemble(text, va), f"asm: {text}")

    def nop(self, va: int) -> Patch:
        ins = self._decode(va)
        if ins is None:
            raise PatchError(f"no instruction at 0x{va:x}")
        return self.apply(va, NOP[self.bin.arch] * ins.size, f"nop: {ins.mnemonic} {ins.op_str}".strip())

    def invert_jump(self, va: int) -> Patch:
        ins = self._decode(va)
        if ins is None or ins.mnemonic not in JCC_PAIRS:
            raise PatchError("not a conditional jump")
        b = bytearray(ins.bytes)
        i = 1 if b[0] == 0x0F else 0             # 0F 8x near form, otherwise 7x short form
        b[i] ^= 0x01
        return self.apply(va, bytes(b), f"invert: {ins.mnemonic} -> {JCC_PAIRS[ins.mnemonic]}")

    def force_jump(self, va: int) -> Patch:
        ins = self._decode(va)
        if ins is None or ins.mnemonic not in JCC_PAIRS:
            raise PatchError("not a conditional jump")
        target = int(ins.op_str, 16)
        enc = self.assemble(f"jmp 0x{target:x}", va)
        if len(enc) > ins.size:
            raise PatchError("an unconditional jump to this target does not fit in the instruction")
        return self.apply(va, enc, f"force: {ins.mnemonic} -> jmp 0x{target:x}")

    def revert(self, va: int) -> Patch:
        p = next((x for x in self.patches if x.va == va), None)
        if not p:
            raise PatchError(f"no patch at 0x{va:x}")
        self.patches.remove(p)
        self._write(p.va, p.old)
        return p

    def _write(self, va: int, data: bytes) -> None:
        s = self.bin.section_at(va)
        off = va - s.va
        s.data = s.data[:off] + data + s.data[off + len(data):]

    def is_patched(self, va: int) -> bool:
        return any(p.va <= va < p.va + len(p.new) for p in self.patches)

    # ------------------------------------------------------------ output
    def patched_bytes(self) -> bytes:
        buf = bytearray(self.original)
        for p in self.patches:
            buf[p.offset:p.offset + len(p.new)] = p.new
        if self.bin.format == "PE" and self.patches:
            try:                                     # keep a valid header checksum where the file had one
                import pefile
                pe = pefile.PE(data=bytes(buf), fast_load=True)
                if pe.OPTIONAL_HEADER.CheckSum:
                    pe.OPTIONAL_HEADER.CheckSum = pe.generate_checksum()
                    buf = bytearray(pe.write())
                pe.close()
            except Exception:
                pass
        return bytes(buf)

    def save(self, dest: str | Path) -> dict:
        dest = Path(dest)
        if dest.resolve() == self.source.resolve():
            raise PatchError("refusing to overwrite the original file: choose a new name")
        if not self.patches:
            raise PatchError("no patches to save")
        data = self.patched_bytes()
        dest.write_bytes(data)
        record = {"source": str(self.source), "source_sha256": hashlib.sha256(self.original).hexdigest(),
                  "patched": str(dest), "patched_sha256": hashlib.sha256(data).hexdigest(),
                  "patches": [{**asdict(p), "old": p.old.hex(), "new": p.new.hex()} for p in self.patches]}
        dest.with_name(dest.name + ".patches.json").write_text(json.dumps(record, indent=2))
        return record
