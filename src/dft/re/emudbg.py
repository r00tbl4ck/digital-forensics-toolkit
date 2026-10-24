"""Interactive debugger on top of the Speakeasy emulator.

Breakpoints (address and API name), single-step, step-over, run-to, register
and memory inspection/patching for Windows PE files and shellcode, with the
code interpreted by the emulator: the sample never runs natively.

Threading model: the emulator runs in its own thread. When it pauses (step,
breakpoint, API breakpoint) the emulator thread services a command queue, so
every Unicorn access happens on the emulator thread.
"""
from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass, field

X86_REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags")
X64_REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
            "eflags")


@dataclass
class PauseInfo:
    pc: int
    reason: str                       # entry / step / breakpoint / api / run_to / stopped
    api: str | None = None
    instruction_count: int = 0
    api_args: list = field(default_factory=list)


class EmuDebugger:
    def __init__(self, path: str, shellcode_arch: str | None = None, on_event=None, api_limit: int = 100000,
                 break_on_entry: bool = True):
        from dft.re.emulate import available
        ok, why = available()
        if not ok:
            raise RuntimeError(why)
        self.path = str(path)
        self.shellcode_arch = shellcode_arch
        self.on_event = on_event or (lambda kind, data: None)
        self.api_limit = api_limit
        self.breakpoints: set[int] = set()
        self.api_breaks: set[str] = set()
        self.api_log: list[dict] = []
        self.icount = 0
        self.state = "idle"               # idle / running / paused / finished
        self.pause: PauseInfo | None = None
        self.error: str | None = None
        self._mode = "step" if break_on_entry else "run"
        self._target: int | None = None
        self._cmds: queue.Queue = queue.Queue()
        self._replies: queue.Queue = queue.Queue()
        self._thread: threading.Thread | None = None
        self._se = None
        self._first = True
        self._stop_event = threading.Event()
        self.ptr_size = 4

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        self._thread = threading.Thread(target=self._main, name="emudbg", daemon=True)
        self.state = "running"
        self._thread.start()

    def _main(self) -> None:
        try:
            from speakeasy import Speakeasy
            from speakeasy.config import SpeakeasyConfig, get_default_config_dict
            cfg = get_default_config_dict()
            cfg["limits"].update(per_run_time=0, total_time=0, api_calls=int(self.api_limit))
            cfg["runs"].update(exports=False, children=False)
            se = Speakeasy(config=SpeakeasyConfig.model_validate(cfg), exit_event=self._stop_event, auto_mount=False)
            self._se = se
            if self.shellcode_arch:
                addr = se.load_shellcode(self.path, self.shellcode_arch)
                self.ptr_size = 8 if self.shellcode_arch in ("x64", "amd64") else 4
                se.add_code_hook(self._on_code)
                se.add_api_hook(self._on_api, module="*", api_name="*")
                se.run_shellcode(addr)
            else:
                mod = se.load_module(self.path)
                self.ptr_size = se.get_ptr_size()
                se.add_code_hook(self._on_code)
                se.add_api_hook(self._on_api, module="*", api_name="*")
                se.run_module(mod)
        except Exception as exc:
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            self.state = "finished"
            self.pause = None
            self.on_event("finished", {"error": self.error, "instructions": self.icount, "api_calls": len(self.api_log)})

    # ------------------------------------------------------------ hooks (emulator thread)
    def _on_code(self, emu, addr, size):
        self.icount += 1
        reason = None
        if self._mode == "step":
            reason = "entry" if self._first else "step"
        elif addr in self.breakpoints:
            reason = "breakpoint"
        elif self._mode == "run_to" and addr == self._target:
            reason = "run_to"
        self._first = False
        if reason:
            self._paused(PauseInfo(addr, reason, instruction_count=self.icount))
        return True

    def _on_api(self, emu, api_name, orig, argv):
        entry = {"n": len(self.api_log), "api": api_name, "args": [hex(a) if isinstance(a, int) else str(a) for a in (argv or [])],
                 "instruction": self.icount}
        name = api_name.split(".")[-1].lower()
        if name in self.api_breaks or api_name.lower() in self.api_breaks:
            try:
                pc = self._se.get_pc()
            except Exception:
                pc = 0
            self._paused(PauseInfo(pc, "api", api_name, self.icount, entry["args"]))
        rv = orig(argv) if orig else 0
        entry["return"] = hex(rv) if isinstance(rv, int) else str(rv)
        self.api_log.append(entry)
        self.on_event("api", entry)
        return rv

    def _paused(self, info: PauseInfo) -> None:
        self.state = "paused"
        self.pause = info
        self.on_event("paused", info)
        while True:
            cmd, args = self._cmds.get()
            if cmd == "resume":
                mode, target = args
                self._mode, self._target = mode, target
                self.state = "running"
                self.pause = None
                return
            if cmd == "stop":
                self._mode = "run"
                self.state = "running"
                self._stop_event.set()
                try:
                    self._se.stop()
                except Exception:
                    pass
                return
            try:
                self._replies.put(("ok", getattr(self, "_do_" + cmd)(*args)))
            except Exception as exc:
                self._replies.put(("err", f"{type(exc).__name__}: {exc}"))

    # ------------------------------------------------------------ commands executed on the emulator thread
    def _do_registers(self):
        names = X64_REGS if self.ptr_size == 8 else X86_REGS
        out = {}
        for n in names:
            try:
                out[n] = self._se.reg_read(n)
            except Exception:
                pass
        return out

    def _do_read(self, addr, size):
        return bytes(self._se.mem_read(addr, size))

    def _do_write(self, addr, data):
        self._se.mem_write(addr, data)
        return len(data)

    def _do_set_reg(self, name, value):
        self._se.reg_write(name, value)
        return True

    def _do_maps(self):
        out = []
        for m in self._se.get_mem_maps():
            out.append({"base": m.base, "size": m.size, "tag": str(m.tag or ""), "perms": str(getattr(m, "prot", ""))})
        return out

    def _do_disasm(self, addr, count):
        import capstone as cs
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if self.ptr_size == 8 else cs.CS_MODE_32)
        try:
            code = bytes(self._se.mem_read(addr, count * 15))
        except Exception:
            code = b""
            for i in range(count * 15):
                try:
                    code += bytes(self._se.mem_read(addr + i, 1))
                except Exception:
                    break
        out = []
        for ins in md.disasm(code, addr):
            sym = None
            try:
                sym = self._se.get_symbol_from_address(ins.address)
            except Exception:
                pass
            out.append({"address": ins.address, "bytes": bytes(ins.bytes).hex(" "), "mnemonic": ins.mnemonic, "op_str": ins.op_str,
                        "size": ins.size, "symbol": sym})
            if len(out) >= count:
                break
        return out

    def _do_symbol(self, addr):
        return self._se.get_symbol_from_address(addr)

    # ------------------------------------------------------------ public API (UI thread)
    def _call(self, cmd, *args, timeout=10):
        if self.state != "paused":
            raise RuntimeError("the emulator must be paused for this command")
        self._cmds.put((cmd, args))
        status, val = self._replies.get(timeout=timeout)
        if status == "err":
            raise RuntimeError(val)
        return val

    def registers(self) -> dict:
        return self._call("registers")

    def read(self, addr: int, size: int) -> bytes:
        return self._call("read", addr, size)

    def write(self, addr: int, data: bytes) -> int:
        return self._call("write", addr, data)

    def set_register(self, name: str, value: int) -> bool:
        return self._call("set_reg", name, value)

    def memory_map(self) -> list[dict]:
        return self._call("maps")

    def disassemble(self, addr: int, count: int = 30) -> list[dict]:
        return self._call("disasm", addr, count)

    def step(self) -> None:
        self._resume("step")

    def step_over(self) -> None:
        if self.state != "paused" or not self.pause:
            return
        ins = self.disassemble(self.pause.pc, 1)
        if ins and ins[0]["mnemonic"].startswith("call"):
            self._resume("run_to", self.pause.pc + ins[0]["size"])
        else:
            self._resume("step")

    def cont(self) -> None:
        self._resume("run")

    def run_to(self, addr: int) -> None:
        self._resume("run_to", addr)

    def _resume(self, mode, target=None):
        if self.state != "paused":
            raise RuntimeError("not paused")
        self.state = "running"
        self.pause = None
        self._cmds.put(("resume", (mode, target)))

    def stop(self) -> None:
        if self.state == "paused":
            self.state = "running"
            self._cmds.put(("stop", ()))
        elif self.state == "running":
            self._stop_event.set()
            try:
                self._se.stop()
            except Exception:
                pass

    def wait(self, states=("paused", "finished"), timeout: float = 30) -> str:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.state in states:
                return self.state
            time.sleep(0.01)
        return self.state
