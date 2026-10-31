"""One-click 'find the base address' of a value, without restarting the program.

Steps (each one honest about what it found):
1. Static check: if the value lives inside a loaded module's image (.data/.bss of the game),
   its address already is ``"module"+offset`` and survives restarts as is.
2. Code-guided offset (optional): a hardware breakpoint watches the value for a few seconds;
   each instruction that touches it (``mov [rax+0x10], edx``) reveals the structure base
   (``rax``) and the field offset (``0x10``) the game itself uses.
3. Pointer search: a pointer map of the process and a backwards search for chains from a
   static module address to the value (see :mod:`dft.re.pointerscan`).
4. Live validation: while the program keeps running (play for a bit), chains are re-resolved
   many times; chains that stop pointing to the value are dropped.
5. Ranking: chains starting in the main executable, using the code-confirmed offset, with few
   levels and small offsets come first.

A chain that survived validation is very likely, not certainly, stable across restarts; the
only final proof is restarting the program and checking (Pointer scanner -> Rescan).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from dft.re.memscan import modules
from dft.re.pointerscan import PointerMap, PointerPath, resolve_path

SYSTEM_LIBS = ("libc.so", "ld-linux", "libm.so", "libstdc++", "libgcc", "libpthread", "ntdll.dll", "kernel32.dll",
               "kernelbase.dll", "ucrtbase.dll", "msvcrt.dll", "libdl.so", "librt.so", "wine", "user32.dll")


@dataclass
class BaseResult:
    path: PointerPath | None             # None for a static address
    module: str
    offset: int                          # module offset of the static address / base pointer
    levels: int
    score: float = 0.0
    code_confirmed: bool = False
    checks: int = 0                      # successful live re-resolutions
    notes: list = field(default_factory=list)

    @property
    def expression(self) -> str:
        if self.path is None:
            return f'"{self.module}"+{self.offset:X}'
        return self.path.text()

    def row(self) -> dict:
        return {"base": f'"{self.module}"+{self.offset:X}',
                "offsets": "" if self.path is None else " ".join(f"{o:X}" for o in self.path.offsets),
                "levels": self.levels, "confirmed_by_code": "yes" if self.code_confirmed else "",
                "live_checks": self.checks, "score": round(self.score, 1), "expression": self.expression,
                "notes": "; ".join(self.notes)}


@dataclass
class CodeOffset:
    instruction: str
    address: int
    base_value: int                      # structure start according to the game's own code
    offset: int                          # field offset inside that structure
    count: int


def main_module(proc) -> str | None:
    mods = modules(proc)
    exe = next((m.name for m in mods if m.name.lower().endswith(".exe")), None)
    if exe:
        return exe
    try:
        name = os.path.basename(os.readlink(f"/proc/{proc.pid}/exe"))
        return next((m.name for m in mods if m.name == name), name)
    except OSError:
        return mods[0].name if mods else None


def static_location(proc, address: int) -> tuple[str, int] | None:
    """(module, offset) when ``address`` lies in a file-backed mapping of a module (not heap/stack)."""
    for m in modules(proc):
        if m.base <= address < m.end:
            for r in proc.regions():
                if r.start <= address < r.end:
                    if r.path.replace(" (deleted)", "") == m.path:
                        return m.name, address - m.base
                    return None
    return None


def code_offsets(proc, address: int, size: int, seconds: float, ptr_size: int = 8, cancelled=None) -> tuple[list[CodeOffset], str]:
    """Watch accesses to ``address`` and derive (structure base, field offset) from each instruction."""
    import capstone as cs
    import capstone.x86 as x86
    from dft.re.watch import Watcher, WatchError
    if address % size:
        size = 1
    try:
        w = Watcher(proc, address, size, "access", ptr_size)
        w.start()
    except WatchError as exc:
        return [], str(exc)
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end and not (cancelled and cancelled()):
            time.sleep(0.05)
    finally:
        w.stop()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if ptr_size == 8 else cs.CS_MODE_32)
    md.detail = True
    out: dict[int, CodeOffset] = {}
    for h in w.hits():
        if not h.raw:
            continue
        ins = next(md.disasm(h.raw, h.address), None)
        if ins is None:
            continue
        try:
            _read, written = ins.regs_access()
        except cs.CsError:
            written = []
        written_full = {Watcher._full(ins.reg_name(r)) for r in written}
        for op in ins.operands:
            if op.type != x86.X86_OP_MEM or not op.mem.base or op.mem.index:
                continue
            base = Watcher._full(ins.reg_name(op.mem.base))
            if base in ("rip", "rsp") or base in written_full or base not in h.registers:
                continue                 # stack/global access, or the register was overwritten by the instruction
            bv = h.registers[base]
            off = address - bv
            if 0 <= off - op.mem.disp < size or off == op.mem.disp:
                c = out.get(bv)
                if c is None or c.count < h.count:
                    out[bv] = CodeOffset(f"{ins.mnemonic} {ins.op_str}", h.address, bv, op.mem.disp, h.count)
    return sorted(out.values(), key=lambda c: -c.count), (w.error or "")


def _heap_overrun(proc, rv, path: PointerPath, ptr_size: int) -> int:
    """How many steps of a chain jump past the end of the heap block they start from.

    glibc malloc keeps each block's size just before it (``size | flags`` at ``ptr - 8``); an offset
    larger than that size only works because two allocations happen to be adjacent right now,
    which will not survive a restart. Not a glibc heap / implausible header -> not counted."""
    from dft.re.cheat import CheatError
    if ptr_size != 8:
        return 0
    bad = 0
    try:
        node = rv.read_ptr(rv.eval(path.base_expr))
        for i, off in enumerate(path.offsets):
            hdr = proc.read(node - 8, 8)
            if hdr and len(hdr) == 8:
                size = int.from_bytes(hdr, "little") & ~0x7
                if 32 <= size <= (1 << 24) and size % 16 == 0 and off >= size - 8:
                    bad += 1
            if i < len(path.offsets) - 1:
                node = rv.read_ptr(node + off)
    except CheatError:
        return 0
    return bad


def find_base(proc, address: int, ptr_size: int = 8, size: int = 4, max_level: int = 5, max_offset: int = 0x1000,
              watch_seconds: float = 0.0, validate_seconds: float = 3.0, max_results: int = 3000,
              progress=None, cancelled=None, log=None) -> list[BaseResult]:
    progress = progress or (lambda p, m: None)
    cancelled = cancelled or (lambda: False)
    log = log or (lambda m: None)
    main = main_module(proc)

    st = static_location(proc, address)
    if st:
        log(f"The value is stored inside {st[0]} itself: its address is already static.")
        return [BaseResult(None, st[0], st[1], 0, 100.0, notes=["static address in a module image"])]

    code: list[CodeOffset] = []
    if watch_seconds > 0:
        progress(2, f"watching which code uses the value for {watch_seconds:g} s - use it in the program now")
        log(f"Watching accesses for {watch_seconds:g} s (hardware breakpoint)…")
        code, err = code_offsets(proc, address, size, watch_seconds, ptr_size, cancelled)
        if err:
            log(f"Code-guided step skipped: {err}")
        elif not code:
            log("No instruction touched the value while watching (the program did not use it); continuing without it.")
        for c in code:
            log(f"Game code: {c.instruction} at {c.address:X} → structure at {c.base_value:X}, field offset +{c.offset:X} "
                f"({c.count} hits)")
    code_last = {c.offset for c in code}

    log("Building the pointer map…")
    pm = PointerMap(proc, ptr_size, cancelled, lambda p, m: progress(5 + p * 0.75, m)).build()
    log(f"{pm.addrs.size:,} pointers in memory. Searching chains up to {max_level} levels, offsets up to {max_offset:X}…")
    paths = pm.scan(address, max_level, max_offset, max_results=max_results)
    log(f"{len(paths):,} candidate chain(s) found.")
    if not paths:
        return []

    res = []
    for p in paths:
        r = BaseResult(p, p.module, p.base_offset, len(p.offsets))
        r.code_confirmed = bool(code_last) and p.offsets[-1] in code_last
        res.append(r)

    if validate_seconds > 0:
        log(f"Validating while the program runs for {validate_seconds:g} s (keep playing)…")
        from dft.re.cheat import Resolver
        rv = Resolver(proc, ptr_size)
        alive = res
        end = time.monotonic() + validate_seconds
        rounds = 0
        while time.monotonic() < end and not cancelled() and alive:
            rounds += 1
            keep = []
            for r in alive:
                if resolve_path(rv, r.path) == address:
                    r.checks += 1
                    keep.append(r)
            alive = keep
            progress(80 + min(19, int(19 * (1 - (end - time.monotonic()) / validate_seconds))),
                     f"validating: {len(alive):,} chain(s) still valid")
            time.sleep(0.1)
        dropped = len(res) - len(alive)
        log(f"Validation: {len(alive):,} chain(s) stayed valid over {rounds} checks, {dropped:,} dropped.")
        res = alive

    from dft.re.cheat import Resolver
    rv2 = Resolver(proc, ptr_size)
    for r in res:
        over = _heap_overrun(proc, rv2, r.path, ptr_size)
        if over:
            r.notes.append("an offset reaches past the end of its heap block (only works by chance)")
        s = 50.0 - 30 * over
        if r.module == main:
            s += 25
        elif any(x in r.module.lower() for x in SYSTEM_LIBS):
            s -= 25
        if r.code_confirmed:
            s += 15
        s -= 6 * (r.levels - 1)
        s -= sum(min(abs(o), 0x1000) for o in r.path.offsets) / 0x200
        r.score = s
    res.sort(key=lambda r: (-r.score, r.levels, r.offset))
    if res:
        log(f"Best: {res[0].expression}")
    return res
