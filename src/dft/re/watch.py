"""'Find out what writes / accesses this address' with x86 hardware breakpoints (Linux ptrace).

A watcher seizes every thread of the target (PTRACE_SEIZE + TRACECLONE), puts the
address in debug register DR0 with DR7 set for write (or read/write) access of
1/2/4/8 bytes, and counts which instructions trigger it. Data breakpoints trap
*after* the instruction, so the reporting instruction is the one that ends at the
trap's instruction pointer.

All ptrace calls must come from one OS thread, so the watcher runs its own
thread; start()/stop()/hits() are safe to call from anywhere. It detaches and
clears the debug registers on stop, so the target keeps running normally.
Linux x86/x86-64 only; reading another process also needs the same ptrace
permission as memory access (child of DFT under ptrace_scope=1).
"""
from __future__ import annotations

import ctypes
import os
import platform
import threading
import time
from dataclasses import dataclass, field

PTRACE_CONT, PTRACE_PEEKUSER, PTRACE_POKEUSER, PTRACE_GETREGS, PTRACE_DETACH = 7, 3, 6, 12, 17
PTRACE_SETOPTIONS, PTRACE_GETEVENTMSG, PTRACE_SEIZE, PTRACE_INTERRUPT = 0x4200, 0x4201, 0x4206, 0x4207
PTRACE_O_TRACECLONE, PTRACE_EVENT_CLONE, PTRACE_EVENT_STOP = 0x8, 3, 128
WALL, WNOHANG = 0x40000000, 1
SIGTRAP, SIGSTOP = 5, 19
DEBUGREG_OFFSET = 848                     # offsetof(struct user, u_debugreg) on x86-64
LEN_BITS = {1: 0b00, 2: 0b01, 4: 0b11, 8: 0b10}


class user_regs_struct(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax",
        "rip", "cs", "eflags", "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs")]


class WatchError(Exception):
    pass


@dataclass
class Hit:
    address: int                          # instruction that accessed the memory
    count: int = 0
    instruction: str = ""
    size: int = 0
    raw: bytes = b""
    registers: dict = field(default_factory=dict)
    threads: set = field(default_factory=set)

    def row(self) -> dict:
        r = self.registers
        regs = " ".join(f"{k}={v:X}" for k, v in r.items() if k in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"))
        return {"count": self.count, "address": f"{self.address:X}", "instruction": self.instruction, "registers": regs}


def supported() -> tuple[bool, str]:
    if not platform.system() == "Linux":
        return False, "hardware breakpoints are implemented for Linux only"
    if platform.machine() not in ("x86_64", "AMD64"):
        return False, f"hardware breakpoints are implemented for x86-64 only (this is {platform.machine()})"
    return True, ""


class Watcher:
    def __init__(self, proc, address: int, size: int = 4, mode: str = "write", ptr_size: int = 8):
        ok, why = supported()
        if not ok:
            raise WatchError(why)
        if size not in LEN_BITS:
            raise WatchError("watch size must be 1, 2, 4 or 8 bytes")
        if address % size:
            raise WatchError(f"address must be aligned to {size} bytes for a hardware breakpoint")
        self.proc, self.pid, self.address, self.size, self.mode, self.ptr_size = proc, proc.pid, address, size, mode, ptr_size
        self._hits: dict[int, Hit] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self.error: str | None = None
        self.threads: set[int] = set()
        self._thread: threading.Thread | None = None
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.restype = ctypes.c_long
        self.libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]

    # ------------------------------------------------------------ public
    def start(self, timeout: float = 5.0) -> None:
        self._thread = threading.Thread(target=self._run, name=f"watch-{self.pid}", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout):
            raise WatchError("timed out attaching to the process")
        if self.error:
            raise WatchError(self.error)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def hits(self) -> list[Hit]:
        with self._lock:
            return sorted(self._hits.values(), key=lambda h: -h.count)

    # ------------------------------------------------------------ ptrace helpers (watcher thread only)
    def _pt(self, req, tid, addr=0, data=0) -> int:
        ctypes.set_errno(0)
        r = self.libc.ptrace(req, tid, ctypes.c_void_p(addr), ctypes.c_void_p(data))
        e = ctypes.get_errno()
        if r == -1 and e:
            raise OSError(e, f"ptrace({req}) on {tid}: {os.strerror(e)}")
        return r

    def _dr7(self) -> int:
        rw = 0b01 if self.mode == "write" else 0b11
        return 0b1 | (rw << 16) | (LEN_BITS[self.size] << 18)

    def _arm(self, tid: int, on: bool = True) -> None:
        self._pt(PTRACE_POKEUSER, tid, DEBUGREG_OFFSET + 7 * 8, 0)                   # disable before changing DR0
        if on:
            self._pt(PTRACE_POKEUSER, tid, DEBUGREG_OFFSET + 0 * 8, self.address)
            self._pt(PTRACE_POKEUSER, tid, DEBUGREG_OFFSET + 6 * 8, 0)
            self._pt(PTRACE_POKEUSER, tid, DEBUGREG_OFFSET + 7 * 8, self._dr7())

    def _wait(self, tid: int, timeout: float = 2.0) -> int:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            p, status = os.waitpid(tid, WALL | WNOHANG)
            if p == tid:
                return status
            time.sleep(0.001)
        raise WatchError(f"thread {tid} did not stop")

    def _seize(self, tid: int) -> None:
        self._pt(PTRACE_SEIZE, tid, 0, PTRACE_O_TRACECLONE)
        self._pt(PTRACE_INTERRUPT, tid)
        self._wait(tid)
        self._arm(tid)
        self._pt(PTRACE_CONT, tid, 0, 0)
        self.threads.add(tid)

    def _tids(self) -> list[int]:
        try:
            return [int(t) for t in os.listdir(f"/proc/{self.pid}/task")]
        except OSError:
            return []

    # ------------------------------------------------------------ main loop
    def _run(self) -> None:
        try:
            for _ in range(3):                         # threads may appear while attaching
                for tid in self._tids():
                    if tid not in self.threads:
                        self._seize(tid)
        except (OSError, WatchError) as exc:
            msg = str(exc)
            if "Operation not permitted" in msg:
                from dft.re.memscan import access_hint
                msg = f"cannot attach a debugger to PID {self.pid}: {access_hint()}"
            self.error = msg
            self._ready.set()
            self._cleanup()
            return
        self._ready.set()
        try:
            while not self._stop.is_set() and self.threads:
                any_event = False
                for tid in list(self.threads):
                    try:
                        p, status = os.waitpid(tid, WALL | WNOHANG)
                    except ChildProcessError:
                        self.threads.discard(tid)
                        continue
                    if p != tid:
                        continue
                    any_event = True
                    self._handle(tid, status)
                if not any_event:
                    time.sleep(0.002)
        except Exception as exc:                       # keep the target alive whatever happens
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            self._cleanup()

    def _handle(self, tid: int, status: int) -> None:
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            self.threads.discard(tid)
            return
        if not os.WIFSTOPPED(status):
            return
        sig = os.WSTOPSIG(status)
        event = status >> 16
        if event == PTRACE_EVENT_CLONE:
            new = ctypes.c_ulong()
            self._pt(PTRACE_GETEVENTMSG, tid, 0, ctypes.addressof(new))
            ntid = int(new.value)
            try:                                       # the new thread starts stopped (auto-attached)
                self._wait(ntid)
                self._arm(ntid)
                self._pt(PTRACE_CONT, ntid, 0, 0)
                self.threads.add(ntid)
            except (OSError, WatchError):
                pass
            self._pt(PTRACE_CONT, tid, 0, 0)
            return
        if event == PTRACE_EVENT_STOP:                 # group-stop / interrupt: just continue
            self._pt(PTRACE_CONT, tid, 0, 0)
            return
        if sig == SIGTRAP:
            dr6 = self._pt(PTRACE_PEEKUSER, tid, DEBUGREG_OFFSET + 6 * 8) & 0xFFFFFFFF
            if dr6 & 0x1:
                self._record(tid)
                self._pt(PTRACE_POKEUSER, tid, DEBUGREG_OFFSET + 6 * 8, 0)
                self._pt(PTRACE_CONT, tid, 0, 0)
                return
        self._pt(PTRACE_CONT, tid, 0, sig if sig != SIGSTOP else 0)                  # pass other signals through

    def _record(self, tid: int) -> None:
        regs = user_regs_struct()
        self._pt(PTRACE_GETREGS, tid, 0, ctypes.addressof(regs))
        names = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip")
        rd = {n: getattr(regs, n) for n in names}
        rd["fs_base"], rd["gs_base"] = regs.fs_base, regs.gs_base
        ins_addr, text, size, raw = self._previous_instruction(regs.rip, rd)
        with self._lock:
            h = self._hits.get(ins_addr)
            if h is None:
                h = self._hits[ins_addr] = Hit(ins_addr, 0, text, size, raw, {n: rd[n] for n in names})
            h.count += 1
            h.threads.add(tid)

    _REG64 = {}

    @classmethod
    def _full(cls, name: str) -> str:
        """eax/ax/al -> rax, r8d/r8w/r8b -> r8."""
        if not cls._REG64:
            for b in "abcd":
                for n in (f"r{b}x", f"e{b}x", f"{b}x", f"{b}l", f"{b}h"):
                    cls._REG64[n] = f"r{b}x"
            for b in ("si", "di", "bp", "sp"):
                for n in (f"r{b}", f"e{b}", b, f"{b}l"):
                    cls._REG64[n] = f"r{b}"
            for i in range(8, 16):
                for n in (f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b"):
                    cls._REG64[n] = f"r{i}"
            cls._REG64.update({"rip": "rip", "eip": "rip"})
        return cls._REG64.get(name, name)

    def _effective(self, md, ins, regs: dict) -> list[int]:
        """Memory addresses an instruction touches, computed from the registers captured AFTER it ran."""
        import capstone.x86 as x86
        out = []
        for op in ins.operands:
            if op.type != x86.X86_OP_MEM:
                continue
            m = op.mem
            ea = m.disp
            if m.base:
                bn = self._full(ins.reg_name(m.base))
                ea += (ins.address + ins.size) if bn == "rip" else regs.get(bn, 0)
            if m.index:
                ea += regs.get(self._full(ins.reg_name(m.index)), 0) * m.scale
            if m.segment and ins.reg_name(m.segment) in ("fs", "gs"):
                ea += regs.get(ins.reg_name(m.segment) + "_base", 0)
            out.append(ea & ((1 << (8 * self.ptr_size)) - 1))
        if ins.mnemonic.startswith(("push", "call")):
            out.append(regs.get("rsp", 0))
        return out

    def _previous_instruction(self, rip: int, regs: dict | None = None) -> tuple[int, str, int, bytes]:
        import capstone as cs
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if self.ptr_size == 8 else cs.CS_MODE_32)
        md.detail = True
        code = self.proc.read(rip - 15, 15) or b""
        cands = []
        for k in range(1, len(code) + 1):              # instructions that end exactly at rip
            ins = next(md.disasm(code[len(code) - k:], rip - k), None)
            if ins is not None and ins.size == k:
                cands.append(ins)
        lo, hi = self.address - 15, self.address + self.size
        for ins in sorted(cands, key=lambda i: -i.size):   # exact: its operand addresses the watched memory
            try:
                if regs and any(lo < ea < hi or ea == self.address for ea in self._effective(md, ins, regs)):
                    return ins.address, f"{ins.mnemonic} {ins.op_str}".strip(), ins.size, bytes(ins.bytes)
            except Exception:
                continue
        mem = [i for i in cands if "[" in i.op_str]
        ins = max(mem, key=lambda i: i.size) if mem else (max(cands, key=lambda i: i.size) if cands else None)
        if ins is None:
            return rip, "(unknown instruction)", 0, b""
        unsure = "" if len(mem) == 1 else "  (?)"         # several decodings fit: flag the guess
        return ins.address, f"{ins.mnemonic} {ins.op_str}".strip() + unsure, ins.size, bytes(ins.bytes)

    def _cleanup(self) -> None:
        for tid in list(self.threads):
            try:
                self._pt(PTRACE_INTERRUPT, tid)
                st = self._wait(tid, 1.0)
                while os.WIFSTOPPED(st) and os.WSTOPSIG(st) == SIGTRAP and (st >> 16) == 0:
                    # a pending breakpoint hit: record it, then wait for the interrupt stop
                    self._record(tid)
                    self._pt(PTRACE_POKEUSER, tid, DEBUGREG_OFFSET + 6 * 8, 0)
                    self._pt(PTRACE_CONT, tid, 0, 0)
                    st = self._wait(tid, 1.0)
                self._arm(tid, on=False)
                self._pt(PTRACE_DETACH, tid, 0, 0)
            except (OSError, WatchError):
                try:
                    self._pt(PTRACE_DETACH, tid, 0, 0)
                except OSError:
                    pass
            self.threads.discard(tid)
