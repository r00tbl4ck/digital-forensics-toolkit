"""Capstone-based recursive-descent disassembler with functions, basic blocks,
control-flow graphs, call graph and cross-references.

Static only: bytes are decoded, never executed.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

import capstone as cs

from dft.re.binary import Binary

_ARCH = {
    "x86": (cs.CS_ARCH_X86, cs.CS_MODE_32),
    "x64": (cs.CS_ARCH_X86, cs.CS_MODE_64),
    "arm": (cs.CS_ARCH_ARM, cs.CS_MODE_ARM),
    "arm64": (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
}
NORETURN = {"exitprocess", "exitthread", "exit", "_exit", "abort", "__stack_chk_fail", "_cexit", "terminateprocess",
            "freelibraryandexitthread", "__assert_fail", "longjmp", "raiseexception", "__cxa_throw"}
PROLOGUES = (b"\x55\x8b\xec", b"\x55\x89\xe5", b"\x55\x48\x89\xe5", b"\x48\x89\x5c\x24", b"\x48\x83\xec",
             b"\x40\x53\x48\x83\xec", b"\x48\x8b\xc4", b"\xf3\x0f\x1e\xfa")
MAX_FUNC_INSNS = 50000


@dataclass
class Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    kind: str = "other"             # call / jmp / jcc / ret / other
    target: int | None = None       # direct branch / call target
    ref: int | None = None          # memory or immediate address referenced
    comment: str = ""


@dataclass
class Block:
    start: int
    insns: list[Insn]
    succs: list[int] = field(default_factory=list)

    @property
    def end(self) -> int:
        last = self.insns[-1]
        return last.address + last.size


@dataclass
class Function:
    address: int
    name: str
    blocks: dict[int, Block] = field(default_factory=dict)
    calls: set[int] = field(default_factory=set)
    api_calls: set[str] = field(default_factory=set)
    string_refs: set[int] = field(default_factory=set)
    unresolved_jumps: int = 0
    truncated: bool = False

    @property
    def insn_count(self) -> int:
        return sum(len(b.insns) for b in self.blocks.values())

    @property
    def size(self) -> int:
        return sum(b.end - b.start for b in self.blocks.values())


class Disassembler:
    def __init__(self, binary: Binary, max_functions: int = 20000, prologue_scan: bool = True, string_min: int = 5):
        if binary.arch not in _ARCH:
            raise ValueError(f"unsupported architecture {binary.arch}")
        self.bin = binary
        self.md = cs.Cs(*_ARCH[binary.arch])
        self.md.detail = True
        self.md.skipdata = False
        self.max_functions = max_functions
        self.prologue_scan = prologue_scan
        self.functions: dict[int, Function] = {}
        self.xrefs: dict[int, list[tuple[int, int, str]]] = defaultdict(list)   # target -> [(from, func, kind)]
        self.strings = binary.strings(string_min)
        self._insn_cache: dict[int, Insn] = {}
        self.warnings: list[str] = list(binary.warnings)
        self.truncated = False

    # ------------------------------------------------------------ decoding
    def decode(self, va: int) -> Insn | None:
        if va in self._insn_cache:
            return self._insn_cache[va]
        code = self.bin.read(va, 16)
        if not code:
            return None
        for ci in self.md.disasm(code, va, 1):
            ins = self._convert(ci)
            self._insn_cache[va] = ins
            return ins
        return None

    def linear(self, va: int, count: int = 200) -> list[Insn]:
        """Linear-sweep listing from any address (for the 'go to address' view)."""
        out = []
        cur = va
        while len(out) < count:
            ins = self.decode(cur)
            if ins is None:
                b = self.bin.read(cur, 1)
                if not b:
                    break
                out.append(Insn(cur, 1, b, "db", f"0x{b[0]:02x}", comment="(not decodable)"))
                cur += 1
                continue
            out.append(ins)
            cur += ins.size
        return out

    def _convert(self, ci) -> Insn:
        ins = Insn(ci.address, ci.size, bytes(ci.bytes), ci.mnemonic, ci.op_str)
        groups = set(ci.groups)
        if cs.CS_GRP_RET in groups or ci.mnemonic in ("ret", "retn", "retf", "iret", "iretd", "iretq"):
            ins.kind = "ret"
        elif cs.CS_GRP_CALL in groups or ci.mnemonic in ("call", "bl", "blx"):
            ins.kind = "call"
        elif cs.CS_GRP_JUMP in groups:
            ins.kind = "jmp" if ci.mnemonic in ("jmp", "b", "br", "bx") else "jcc"
        elif ci.mnemonic in ("hlt", "ud2"):
            ins.kind = "ret"
        arch = self.bin.arch
        try:
            if arch in ("x86", "x64"):
                from capstone import x86_const as X
                for op in ci.operands:
                    if op.type == X.X86_OP_IMM:
                        if ins.kind in ("call", "jmp", "jcc"):
                            ins.target = op.imm & (0xFFFFFFFFFFFFFFFF if arch == "x64" else 0xFFFFFFFF)
                        elif self.bin.section_at(op.imm):
                            ins.ref = op.imm
                    elif op.type == X.X86_OP_MEM:
                        if op.mem.base == X.X86_REG_RIP:
                            ins.ref = ci.address + ci.size + op.mem.disp
                        elif op.mem.base == 0 and op.mem.index == 0:
                            ins.ref = op.mem.disp & 0xFFFFFFFFFFFFFFFF
            elif arch == "arm64":
                from capstone import arm64_const as A
                for op in ci.operands:
                    if op.type == A.ARM64_OP_IMM:
                        if ins.kind in ("call", "jmp", "jcc"):
                            ins.target = op.imm
                        elif self.bin.section_at(op.imm):
                            ins.ref = op.imm
            else:
                from capstone import arm_const as A
                for op in ci.operands:
                    if op.type == A.ARM_OP_IMM:
                        if ins.kind in ("call", "jmp", "jcc"):
                            ins.target = op.imm
                        elif self.bin.section_at(op.imm):
                            ins.ref = op.imm
        except Exception:
            pass
        if ins.kind == "jcc" and arch.startswith("arm") and ci.mnemonic in ("b", "br"):
            ins.kind = "jmp"
        self._annotate(ins)
        return ins

    def _annotate(self, ins: Insn) -> None:
        b = self.bin
        notes = []
        for va in (ins.target, ins.ref):
            if va is None:
                continue
            if va in b.imports:
                notes.append(b.imports[va])
            elif (nm := b.name_of(va)):
                notes.append(nm)
            elif va in self.strings:
                s = self.strings[va]
                notes.append('"' + (s[:80] + "…" if len(s) > 80 else s).replace("\n", "\\n") + '"')
        # pointer-to-pointer: mov reg,[slot] where slot is an IAT entry already handled; also data pointing at strings
        if not notes and ins.ref is not None and b.section_at(ins.ref) and not b.is_code(ins.ref):
            ptr = int.from_bytes(b.read(ins.ref, 8 if b.arch == "x64" else 4).ljust(8, b"\x00"), "little")
            if ptr in self.strings:
                notes.append('-> "' + self.strings[ptr][:80] + '"')
        ins.comment = "; ".join(notes)

    def api_name(self, ins: Insn) -> str | None:
        """Import called by this instruction (direct IAT call, thunk jump or ELF PLT stub)."""
        for va in (ins.ref, ins.target):
            if va is None:
                continue
            if va in self.bin.imports:
                return self.bin.imports[va]
            if va in self.bin.plt:
                return self.bin.plt[va]
            thunk = self._thunk_target(va)
            if thunk:
                return thunk
        return None

    def _thunk_target(self, va: int) -> str | None:
        """`jmp [iat]` thunks (MSVC import thunks, ELF PLT entries)."""
        if not self.bin.is_code(va):
            return None
        ins = self.decode(va)
        if ins is None:
            return None
        if ins.mnemonic == "endbr64":
            ins = self.decode(va + ins.size)
        if ins and ins.kind == "jmp" and ins.ref in self.bin.imports:
            return self.bin.imports[ins.ref]
        return None

    # ------------------------------------------------------------ analysis
    def analyze(self, progress=None, cancelled=None) -> "Disassembler":
        b = self.bin
        roots: list[tuple[int, str]] = []
        if b.entry is not None and b.is_code(b.entry):
            roots.append((b.entry, "entry"))
        for va, nm in list(b.exports.items()) + list(b.symbols.items()):
            if b.is_code(va):
                roots.append((va, nm))
        seen = set()
        queue = []
        for va, nm in roots:
            if va not in seen:
                seen.add(va)
                queue.append((va, nm))
        i = 0
        while i < len(queue):
            if cancelled and cancelled():
                break
            if len(self.functions) >= self.max_functions:
                self.truncated = True
                self.warnings.append(f"function limit ({self.max_functions}) reached; analysis truncated")
                break
            va, nm = queue[i]
            i += 1
            f = self._explore(va, nm)
            self.functions[va] = f
            for c in sorted(f.calls):
                if c not in seen and b.is_code(c) and not self._thunk_target(c):
                    seen.add(c)
                    queue.append((c, b.name_of(c) or f"sub_{c:x}"))
            if progress and i % 50 == 0:
                progress(min(90, 5 + i * 85 // max(len(queue), 1)), f"{len(self.functions)} functions")
        if self.prologue_scan and b.arch in ("x86", "x64") and not self.truncated:
            covered = self._covered()
            for s in b.sections:
                if not s.executable:
                    continue
                for pat in PROLOGUES:
                    start = 0
                    while (k := s.data.find(pat, start)) != -1 and len(self.functions) < self.max_functions:
                        start = k + 1
                        va = s.va + k
                        if va in self.functions or va in covered:
                            continue
                        if k and s.data[k - 1] not in (0xCC, 0x90, 0xC3, 0x00, 0xC2) and k % 16:
                            continue          # require padding/alignment before a guessed function start
                        f = self._explore(va, f"sub_{va:x}")
                        if f.insn_count >= 3:
                            self.functions[va] = f
                            covered |= self._covered_by(f)
        self._build_xrefs()
        return self

    def _explore(self, start: int, name: str) -> Function:
        f = Function(start, name)
        insns: dict[int, Insn] = {}
        leaders = {start}
        work = [start]
        count = 0
        while work:
            cur = work.pop()
            while cur not in insns:
                if count >= MAX_FUNC_INSNS:
                    f.truncated = True
                    work.clear()
                    break
                ins = self.decode(cur)
                if ins is None or not self.bin.is_code(cur):
                    break
                insns[cur] = ins
                count += 1
                nxt = cur + ins.size
                if ins.kind == "ret":
                    break
                if ins.kind == "call":
                    api = self.api_name(ins)
                    if api:
                        f.api_calls.add(api)
                        if api.split("!")[-1].lower() in NORETURN:
                            break
                    elif ins.target is not None:
                        f.calls.add(ins.target)
                    cur = nxt
                    continue
                if ins.kind == "jmp":
                    api = self.api_name(ins)
                    if api:
                        f.api_calls.add(api)
                    elif ins.target is not None:
                        if ins.target in self.functions and ins.target != start:
                            f.calls.add(ins.target)          # tail call
                        elif self.bin.is_code(ins.target):
                            leaders.add(ins.target)
                            work.append(ins.target)
                    else:
                        f.unresolved_jumps += 1             # jump table / computed jump
                    break
                if ins.kind == "jcc":
                    if ins.target is not None and self.bin.is_code(ins.target):
                        leaders.add(ins.target)
                        work.append(ins.target)
                    leaders.add(nxt)
                cur = nxt
            # (loop exits when reaching already-decoded code)
        # split into basic blocks
        order = sorted(insns)
        idx = {a: i for i, a in enumerate(order)}
        for ld in sorted(leaders):
            if ld not in insns:
                continue
            blk = Block(ld, [])
            j = idx[ld]
            while j < len(order):
                a = order[j]
                if blk.insns and (a in leaders or a != blk.insns[-1].address + blk.insns[-1].size):
                    if a == blk.insns[-1].address + blk.insns[-1].size and blk.insns[-1].kind not in ("ret", "jmp"):
                        blk.succs.append(a)
                    break
                ins = insns[a]
                blk.insns.append(ins)
                j += 1
                if ins.kind in ("ret", "jmp", "jcc"):
                    if ins.kind == "jcc":
                        if ins.target in insns:
                            blk.succs.append(ins.target)
                        nxt = ins.address + ins.size
                        if nxt in insns:
                            blk.succs.append(nxt)
                    elif ins.kind == "jmp" and ins.target in insns:
                        blk.succs.append(ins.target)
                    break
            if blk.insns:
                f.blocks[ld] = blk
        for blk in f.blocks.values():
            for ins in blk.insns:
                for va in (ins.ref, ins.target):
                    if va in self.strings:
                        f.string_refs.add(va)
        return f

    def _covered_by(self, f: Function) -> set[int]:
        return {i.address for b in f.blocks.values() for i in b.insns}

    def _covered(self) -> set[int]:
        out: set[int] = set()
        for f in self.functions.values():
            out |= self._covered_by(f)
        return out

    def _build_xrefs(self) -> None:
        self.xrefs.clear()
        for f in self.functions.values():
            for blk in f.blocks.values():
                for ins in blk.insns:
                    api = self.api_name(ins) if ins.kind in ("call", "jmp") else None
                    if api:
                        self.xrefs[api].append((ins.address, f.address, ins.kind))
                    for va in {ins.target, ins.ref} - {None}:
                        kind = ins.kind if va == ins.target else "data"
                        self.xrefs[va].append((ins.address, f.address, kind))

    # ------------------------------------------------------------ queries
    def function_containing(self, va: int) -> Function | None:
        if va in self.functions:
            return self.functions[va]
        for f in self.functions.values():
            for blk in f.blocks.values():
                if blk.start <= va < blk.end:
                    return f
        return None

    def listing(self, f: Function) -> list[Insn]:
        return [i for a in sorted(f.blocks) for i in f.blocks[a].insns]

    def callers(self, va: int) -> list[int]:
        return sorted({fn for _, fn, k in self.xrefs.get(va, []) if k == "call"})

    def summary_rows(self) -> list[dict]:
        rows = []
        for f in sorted(self.functions.values(), key=lambda x: x.address):
            rows.append({"address": f"0x{f.address:x}", "name": f.name, "size": f.size, "instructions": f.insn_count,
                         "blocks": len(f.blocks), "calls": len(f.calls), "callers": len(self.callers(f.address)),
                         "api_calls": ", ".join(sorted(a.split("!")[-1] for a in f.api_calls))[:500],
                         "strings": len(f.string_refs), "unresolved_jumps": f.unresolved_jumps})
        return rows

    def call_graph(self) -> list[tuple[int, int]]:
        return [(f.address, c) for f in self.functions.values() for c in sorted(f.calls) if c in self.functions]


def format_insn(ins: Insn) -> str:
    return f"{ins.address:016x}  {ins.raw.hex(' '):<30} {ins.mnemonic:<8} {ins.op_str}" + (f"    ; {ins.comment}" if ins.comment else "")
