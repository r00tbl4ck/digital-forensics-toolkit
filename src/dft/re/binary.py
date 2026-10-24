"""Load PE / ELF / raw images into a virtual-address view for the disassembler."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from dft.core.safety import open_readonly


@dataclass
class Section:
    name: str
    va: int
    size: int
    data: bytes
    executable: bool
    file_offset: int = 0

    @property
    def end(self) -> int:
        return self.va + max(self.size, len(self.data))


@dataclass
class Binary:
    path: str
    format: str                     # PE / ELF / raw
    arch: str                       # x86 / x64 / arm / arm64
    image_base: int
    entry: int | None
    sections: list[Section]
    imports: dict[int, str] = field(default_factory=dict)      # IAT/GOT slot VA -> "dll!func"
    exports: dict[int, str] = field(default_factory=dict)      # VA -> name
    symbols: dict[int, str] = field(default_factory=dict)      # VA -> name (ELF symtab, PE debug names)
    plt: dict[int, str] = field(default_factory=dict)          # ELF PLT stub VA -> name
    warnings: list[str] = field(default_factory=list)

    def section_at(self, va: int) -> Section | None:
        for s in self.sections:
            if s.va <= va < s.end:
                return s
        return None

    def read(self, va: int, n: int) -> bytes:
        s = self.section_at(va)
        if not s:
            return b""
        off = va - s.va
        chunk = s.data[off:off + n]
        return chunk + b"\x00" * min(n - len(chunk), max(0, s.size - off - len(chunk)))

    def is_code(self, va: int) -> bool:
        s = self.section_at(va)
        return bool(s and s.executable)

    def name_of(self, va: int) -> str | None:
        return self.exports.get(va) or self.symbols.get(va) or self.plt.get(va)

    def va_to_offset(self, va: int) -> int | None:
        s = self.section_at(va)
        if s and va - s.va < len(s.data):
            return s.file_offset + (va - s.va)
        return None

    def strings(self, min_len: int = 5, limit: int = 100000) -> dict[int, str]:
        """VA -> string for ASCII and UTF-16LE strings in every non-empty section."""
        out: dict[int, str] = {}
        for s in self.sections:
            for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % min_len, s.data):
                out[s.va + m.start()] = m.group().decode("ascii")
                if len(out) >= limit:
                    return out
            for m in re.finditer(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len, s.data):
                out.setdefault(s.va + m.start(), m.group().decode("utf-16le"))
                if len(out) >= limit:
                    return out
        return out


def load(path: str | Path, raw_arch: str = "x86", raw_base: int = 0) -> Binary:
    p = Path(path)
    with open_readonly(p) as fh:
        data = fh.read()
    if data[:2] == b"MZ":
        try:
            return _load_pe(p, data)
        except Exception as exc:          # malformed PE: fall back to a raw view so the analyst still sees bytes
            b = _load_raw(p, data, raw_arch, raw_base)
            b.warnings.append(f"PE parsing failed ({type(exc).__name__}: {exc}); showing raw bytes")
            return b
    if data[:4] == b"\x7fELF":
        try:
            return _load_elf(p, data)
        except Exception as exc:
            b = _load_raw(p, data, raw_arch, raw_base)
            b.warnings.append(f"ELF parsing failed ({type(exc).__name__}: {exc}); showing raw bytes")
            return b
    return _load_raw(p, data, raw_arch, raw_base)


def _load_raw(p, data, arch, base) -> Binary:
    return Binary(str(p), "raw", arch, base, base, [Section("raw", base, len(data), data, True, 0)])


def _load_pe(p: Path, data: bytes) -> Binary:
    import pefile
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                           pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                                           pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
    machine = pe.FILE_HEADER.Machine
    arch = {0x14C: "x86", 0x8664: "x64", 0x1C0: "arm", 0x1C4: "arm", 0xAA64: "arm64"}.get(machine, "x86")
    base = pe.OPTIONAL_HEADER.ImageBase
    secs = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        raw = s.get_data()
        exec_ = bool(s.Characteristics & 0x20000000) or bool(s.Characteristics & 0x00000020)
        secs.append(Section(name, base + s.VirtualAddress, max(s.Misc_VirtualSize, len(raw)), raw, exec_, s.PointerToRawData))
    if not secs:
        secs.append(Section("headers", base, len(data), data, True, 0))
    b = Binary(str(p), "PE", arch, base, base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, secs)
    if pe.OPTIONAL_HEADER.AddressOfEntryPoint == 0:
        b.entry = None
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []) or []:
            dll = entry.dll.decode("latin-1", "replace") if entry.dll else "?"
            for imp in entry.imports:
                nm = imp.name.decode("latin-1", "replace") if imp.name else f"ord{imp.ordinal}"
                if imp.address:
                    b.imports[imp.address] = f"{dll}!{nm}"
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp:
        for e in exp.symbols:
            if e.address and not e.forwarder:
                b.exports[base + e.address] = e.name.decode("latin-1", "replace") if e.name else f"ord{e.ordinal}"
    return b


def _load_elf(p: Path, data: bytes) -> Binary:
    import io
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection
    elf = ELFFile(io.BytesIO(data))
    m = elf["e_machine"]
    arch = {"EM_386": "x86", "EM_X86_64": "x64", "EM_ARM": "arm", "EM_AARCH64": "arm64"}.get(m, "x64")
    secs = []
    for s in elf.iter_sections():
        if not s["sh_addr"] or s["sh_type"] == "SHT_NULL":
            continue
        raw = b"" if s["sh_type"] == "SHT_NOBITS" else s.data()
        secs.append(Section(s.name, s["sh_addr"], s["sh_size"], raw, bool(s["sh_flags"] & 0x4), s["sh_offset"]))
    if not secs:          # stripped of section headers: use program segments
        for i, seg in enumerate(elf.iter_segments()):
            if seg["p_type"] == "PT_LOAD":
                secs.append(Section(f"seg{i}", seg["p_vaddr"], seg["p_memsz"], seg.data(), bool(seg["p_flags"] & 1), seg["p_offset"]))
    b = Binary(str(p), "ELF", arch, 0, elf["e_entry"] or None, secs)
    for s in elf.iter_sections():
        if isinstance(s, SymbolTableSection):
            for sym in s.iter_symbols():
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] and sym.name:
                    (b.exports if s.name == ".dynsym" else b.symbols)[sym["st_value"]] = sym.name
    # GOT slots for imported functions, then PLT stubs that jump through them
    dynsym = elf.get_section_by_name(".dynsym")
    for s in elf.iter_sections():
        if isinstance(s, RelocationSection) and dynsym is not None and s["sh_link"] and \
                elf.get_section(s["sh_link"]).name == ".dynsym":
            for rel in s.iter_relocations():
                idx = rel["r_info_sym"]
                if idx:
                    nm = dynsym.get_symbol(idx).name
                    if nm:
                        b.imports[rel["r_offset"]] = nm
    return b
