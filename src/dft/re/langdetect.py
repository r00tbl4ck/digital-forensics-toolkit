"""Identify the source language / compiler / packer of an executable from the traces they leave.

Every result lists the evidence it is based on. Detection is heuristic: a
missing trace does not prove anything, and stripped or packed binaries can
hide their origin completely.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field


@dataclass
class Detection:
    language: str
    toolchain: str
    confidence: str                     # high / medium / low
    evidence: list[str] = field(default_factory=list)
    readable_source: str = ""           # how to get closer to the original source

    def row(self) -> dict:
        return {"language": self.language, "toolchain": self.toolchain, "confidence": self.confidence,
                "evidence": "; ".join(self.evidence[:6]), "how_to_read_it": self.readable_source}


RICH_PRODUCTS = {  # selected @comp.id product ids from the Rich header
    0x0104: "MSVC C (VS2015+)", 0x0105: "MSVC C++ (VS2015+)", 0x0102: "MSVC linker (VS2015+)", 0x0103: "MASM (VS2015+)",
    0x00e0: "MSVC C (VS2013)", 0x00e1: "MSVC C++ (VS2013)", 0x00ce: "MSVC C (VS2012)", 0x00cf: "MSVC C++ (VS2012)",
    0x00aa: "MSVC C (VS2010)", 0x00ab: "MSVC C++ (VS2010)", 0x0083: "MSVC C (VS2008)", 0x0084: "MSVC C++ (VS2008)",
    0x006d: "MSVC C (VS2005)", 0x006e: "MSVC C++ (VS2005)", 0x005d: "MSVC C (VS2003)", 0x005e: "MSVC C++ (VS2003)",
    0x001c: "MSVC C (VC6)", 0x001d: "MSVC C++ (VC6)", 0x000a: "MSVC C (VC6)", 0x000b: "MSVC C++ (VC6)",
}
DECOMPILE_NATIVE = "Disassembly + Ghidra C pseudo-code (the original source cannot be recovered from machine code)"


def _rich(data: bytes) -> list[str]:
    i = data.find(b"Rich", 0x80, 0x400)
    if i < 0:
        return []
    key = data[i + 4:i + 8]
    start = None
    for j in range(0x80, i, 4):
        if bytes(a ^ b for a, b in zip(data[j:j + 4], key)) == b"DanS":
            start = j
            break
    if start is None:
        return []
    out = []
    for j in range(start + 16, i, 8):
        comp = struct.unpack("<I", bytes(a ^ b for a, b in zip(data[j:j + 4], key)))[0]
        prod = comp >> 16
        if prod in RICH_PRODUCTS:
            out.append(RICH_PRODUCTS[prod])
    return sorted(set(out))


def detect(data: bytes, binary=None) -> list[Detection]:
    """``data``: whole file; ``binary``: optional dft.re.binary.Binary for section and import names."""
    out: list[Detection] = []
    imports = " ".join((binary.imports or {}).values()).lower() if binary else ""
    sections = [s.name for s in binary.sections] if binary else []
    fmt = binary.format if binary else ("PE" if data[:2] == b"MZ" else "ELF" if data[:4] == b"\x7fELF" else "raw")

    def has(*pats, n=1):
        found = [p.decode("latin-1") if isinstance(p, bytes) else p for p in pats if (p in data if isinstance(p, bytes) else False)]
        return found if len(found) >= n else []

    # ---- managed / scripted: the original source is (largely) recoverable
    if fmt == "PE" and binary is not None:
        try:
            import pefile
            pe = pefile.PE(data=data, fast_load=True)
            clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
            if clr.VirtualAddress and clr.Size:
                ev = ["CLR runtime header present (data directory 14)"] + has(b"mscoree.dll", b"_CorExeMain", b"_CorDllMain")
                lang = "VB.NET" if b"Microsoft.VisualBasic" in data else "F#" if b"FSharp.Core" in data else "C# (.NET)"
                out.append(Detection(lang, ".NET / CLR", "high", ev,
                                     "Decompiles to near-original C#: open it in ILSpy or dnSpyEx (not bundled with DFT)"))
            pe.close()
        except Exception:
            pass
    if b"PYZ-00.pyz" in data or b"pyi-runtime-tmpdir" in data or b"_MEIPASS" in data or re.search(rb"python3\d{1,2}\.dll", data):
        ev = has(b"PYZ-00.pyz", b"pyi-runtime-tmpdir", b"_MEIPASS") + [m.decode() for m in set(re.findall(rb"python3\d{1,2}\.dll", data))][:2]
        out.append(Detection("Python", "PyInstaller bundle", "high" if len(ev) > 1 else "medium", ev,
                             "Extract the .pyc files (pyinstxtractor) and decompile them (pycdc / decompyle3): close to the original Python"))
    if b"AU3!EA06" in data or b"AutoIt v3" in data or b">>>AUTOIT SCRIPT<<<" in data:
        out.append(Detection("AutoIt", "AutoIt3 compiled script", "high", has(b"AU3!EA06", b"AutoIt v3", b">>>AUTOIT SCRIPT<<<"),
                             "The embedded script can be extracted almost verbatim (e.g. AutoIt-Ripper)"))
    if "msvbvm60.dll" in imports or "msvbvm50.dll" in imports:
        out.append(Detection("Visual Basic 6", "VB5/6 runtime", "high", ["imports MSVBVM60/50.DLL"],
                             "P-code samples decompile well with VB Decompiler; native-code ones only partly"))
    if data[:4] == b"\xca\xfe\xba\xbe" and data[4:6] == b"\x00\x00":
        out.append(Detection("Java", "JVM class file", "high", ["CAFEBABE class-file magic"], "Decompile with CFR/Procyon/JD: near-original Java"))
    if b"Electron" in data and b"app.asar" in data:
        out.append(Detection("JavaScript", "Electron", "medium", ["Electron runtime", "app.asar"], "Unpack app.asar: original JavaScript"))
    # ---- native languages
    go = has(b"Go build ID:", b"runtime.gopanic", b"go.buildid", b"runtime.morestack")
    if ".gopclntab" in sections or "gopclntab" in " ".join(sections):
        go.insert(0, "section .gopclntab")
    m = re.search(rb"go1\.\d{1,2}(?:\.\d{1,2})?", data)
    if go:
        if m:
            go.append(m.group().decode())
        out.append(Detection("Go", "gc (Go toolchain)" + (f" {m.group().decode()}" if m else ""), "high" if len(go) > 1 else "medium",
                             go, DECOMPILE_NATIVE + "; Go function names survive in pclntab (Ghidra / GoReSym recover them)"))
    rust = has(b"rust_panic", b"rust_begin_unwind", b"/rustc/", b".cargo/registry", b"core::panicking", b"RUST_BACKTRACE")
    if rust:
        m = re.search(rb"rustc/[0-9a-f]{40}", data) or re.search(rb"rustc-\d+\.\d+\.\d+", data)
        out.append(Detection("Rust", "rustc" + (f" ({m.group().decode()[:20]})" if m else ""), "high" if len(rust) > 1 else "medium",
                             rust, DECOMPILE_NATIVE + "; mangled Rust names are demangled by Ghidra where symbols remain"))
    delphi = has(b"Borland", b"Embarcadero", b"TObject", b"System.SysUtils", b"FastMM", b"SOFTWARE\\Borland\\Delphi", n=2)
    if delphi or ("BSS" in sections and "CODE" in sections):
        out.append(Detection("Delphi / Object Pascal", "Borland / Embarcadero", "high" if len(delphi) >= 3 else "medium",
                             delphi or ["CODE/DATA/BSS section names"], DECOMPILE_NATIVE + "; IDR (Interactive Delphi Reconstructor) recovers forms and classes"))
    nim = has(b"nimGC", b"NimMain", b"@nim", b"fatal.nim", b"sysFatal")
    if nim:
        out.append(Detection("Nim", "Nim compiler (via C)", "medium", nim, DECOMPILE_NATIVE))
    # ---- C / C++ toolchains (only if nothing more specific matched a native language)
    native = not any(d.language in ("Go", "Rust", "Delphi / Object Pascal", "Nim") for d in out)
    managed = any(d.toolchain == ".NET / CLR" for d in out)
    if native and not managed:
        rich = _rich(data) if fmt == "PE" else []
        cpp = has(b".?AV", b"??_7", b"type_info", b"std::", b"bad_alloc", b"_CxxThrowException", b"__cxa_throw", b"_ZNSt", b"_ZTV")
        cpp += [i for i in ("msvcp", "libstdc++", "__cxa_throw", "__cxa_begin_catch", "_znw") if i in imports]   # not __cxa_finalize: every glibc C program imports it
        gcc = re.findall(rb"GCC: \([^)]{1,60}\) [\d.]+", data)
        clang = re.search(rb"clang version [\d.]+", data)
        mingw = has(b"Mingw-w64 runtime failure", b"mingw_", b"__mingw", b"libgcc_s_dw2", b"libgcc_s_seh")
        if rich:
            lang = "C++" if any("C++" in r for r in rich) or cpp else "C"
            out.append(Detection(lang, "Microsoft Visual C++", "high", ["Rich header: " + ", ".join(rich[:4])] + cpp[:3], DECOMPILE_NATIVE))
        elif mingw or (fmt == "PE" and gcc):
            out.append(Detection("C++" if cpp else "C", "MinGW / GCC", "high" if mingw and gcc else "medium",
                                 mingw + [g.decode() for g in gcc[:1]] + cpp[:3], DECOMPILE_NATIVE))
        elif gcc or clang:
            tc = clang.group().decode() if clang else gcc[0].decode()
            out.append(Detection("C++" if cpp else "C", tc, "high", [tc] + cpp[:3], DECOMPILE_NATIVE))
        elif cpp:
            out.append(Detection("C++", "unknown compiler", "medium", cpp[:5], DECOMPILE_NATIVE))
        elif fmt == "PE" and any(x in imports for x in ("msvcrt", "vcruntime", "ucrtbase", "api-ms-win-crt")):
            out.append(Detection("C/C++", "Microsoft C runtime", "low", ["imports the Microsoft C runtime"], DECOMPILE_NATIVE))
    # ---- packers (hide the real language until unpacked)
    upx = [s for s in sections if s.upper().startswith("UPX")] + has(b"UPX!")
    if upx:
        out.append(Detection("(packed)", "UPX packer", "high", upx[:3], "Unpack first (upx -d on a COPY), then analyse the unpacked file"))
    for sig, name in ((b".themida", "Themida"), (b".vmp0", "VMProtect"), (b"MPRESS1", "MPRESS"), (b".aspack", "ASPack"),
                      (b"PEC2", "PECompact"), (b"Enigma", "Enigma Protector")):
        if sig in data or sig.decode() in sections:
            out.append(Detection("(packed)", name, "medium", [f"marker {sig.decode()}"],
                                 "Protected/packed: the language underneath is hidden until it is unpacked"))
    if not out:
        out.append(Detection("unknown", "no recognisable compiler traces", "low", ["stripped, packed, hand-written or an unknown toolchain"],
                             DECOMPILE_NATIVE))
    return out
