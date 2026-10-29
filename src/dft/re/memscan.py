"""Live process memory scanner/editor (Cheat-Engine-style value scanning).

* first scan: exact value, value range, unknown initial value, text, byte pattern (with ?? wildcards)
* next scan: exact, changed, unchanged, increased, decreased, increased/decreased by, range
* read / write values, hex dumps, region list

Backends: Linux (/proc/<pid>/maps + /proc/<pid>/mem) and Windows (ReadProcessMemory /
WriteProcessMemory via ctypes). Access is limited by the operating system: on Linux
with kernel.yama.ptrace_scope=1 (the default on most distributions) only processes
started by DFT itself can be read; nothing here bypasses that.

This acts on live processes on the analyst's machine. Do not attach it to a
malware sample running on the host - analyse malware in the emulator or VM.
"""
from __future__ import annotations

import os
import re
import struct
import subprocess
import sys
from dataclasses import dataclass

import numpy as np

TYPES = {"int8": "<i1", "uint8": "<u1", "int16": "<i2", "uint16": "<u2", "int32": "<i4", "uint32": "<u4", "int64": "<i8",
         "uint64": "<u8", "float": "<f4", "double": "<f8"}
TEXT_TYPES = ("string", "utf16", "bytes")
CHUNK = 16 << 20


class AccessDenied(PermissionError):
    pass


@dataclass
class Region:
    start: int
    end: int
    perms: str
    path: str = ""

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def writable(self) -> bool:
        return "w" in self.perms

    @property
    def readable(self) -> bool:
        return "r" in self.perms


def ptrace_scope() -> int | None:
    try:
        return int(open("/proc/sys/kernel/yama/ptrace_scope").read().strip())
    except (OSError, ValueError):
        return None


def access_hint() -> str:
    s = ptrace_scope()
    if s == 1:
        return ("kernel.yama.ptrace_scope=1: only processes started from DFT (use 'Start program') can be read. "
                "Lowering it (sudo sysctl kernel.yama.ptrace_scope=0) weakens system security; prefer starting the target from DFT.")
    if s and s >= 2:
        return f"kernel.yama.ptrace_scope={s}: process memory access is restricted to root (or disabled)."
    return "Process memory access requires the same user (or administrator rights)."


def list_processes() -> list[dict]:
    out = []
    if sys.platform.startswith("linux"):
        me = os.getuid()
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            try:
                st = os.stat(f"/proc/{d}")
                name = open(f"/proc/{d}/comm").read().strip()
                cmd = open(f"/proc/{d}/cmdline", "rb").read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
                ppid = int(open(f"/proc/{d}/stat").read().rsplit(")", 1)[1].split()[1])
            except (OSError, IndexError, ValueError):
                continue
            out.append({"pid": int(d), "ppid": ppid, "name": name, "user_owned": st.st_uid == me, "cmdline": cmd[:500]})
    else:
        try:
            import psutil
            for p in psutil.process_iter(["pid", "ppid", "name", "cmdline", "username"]):
                i = p.info
                out.append({"pid": i["pid"], "ppid": i["ppid"], "name": i["name"], "user_owned": True,
                            "cmdline": " ".join(i["cmdline"] or [])[:500]})
        except ImportError:
            pass
    return sorted(out, key=lambda x: x["pid"])


class ProcessMemory:
    def __init__(self, pid: int):
        self.pid = int(pid)

    def regions(self) -> list[Region]:
        raise NotImplementedError

    def read(self, addr: int, size: int) -> bytes | None:
        raise NotImplementedError

    def write(self, addr: int, data: bytes) -> None:
        raise NotImplementedError

    def close(self) -> None:
        pass


class LinuxProcess(ProcessMemory):
    def __init__(self, pid: int):
        super().__init__(pid)
        try:
            state = open(f"/proc/{self.pid}/stat").read().rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            raise ProcessLookupError(f"no process {pid}") from None
        if state in ("Z", "X"):
            raise ProcessLookupError(f"process {pid} has exited (no memory left to scan)")
        try:
            self._fh = open(f"/proc/{self.pid}/mem", "rb", buffering=0)
        except PermissionError as exc:
            raise AccessDenied(f"cannot read memory of PID {pid}: {exc.strerror}. {access_hint()}") from exc
        except FileNotFoundError as exc:
            raise ProcessLookupError(f"no process {pid}") from exc
        self._wfh = None

    def regions(self) -> list[Region]:
        out = []
        for line in open(f"/proc/{self.pid}/maps"):
            parts = line.split(maxsplit=5)
            a, b = (int(x, 16) for x in parts[0].split("-"))
            path = parts[5].strip() if len(parts) > 5 else ""
            if path in ("[vvar]", "[vsyscall]", "[vvar_vclock]"):
                continue
            out.append(Region(a, b, parts[1], path))
        return out

    def read(self, addr: int, size: int) -> bytes | None:
        try:
            self._fh.seek(addr)
            return self._fh.read(size)
        except (OSError, OverflowError, ValueError):
            return None

    def write(self, addr: int, data: bytes) -> None:
        if self._wfh is None:
            try:
                self._wfh = open(f"/proc/{self.pid}/mem", "r+b", buffering=0)
            except PermissionError as exc:
                raise AccessDenied(f"cannot write memory of PID {self.pid}: {exc.strerror}. {access_hint()}") from exc
        self._wfh.seek(addr)
        self._wfh.write(data)

    def close(self) -> None:
        for f in (self._fh, self._wfh):
            if f:
                f.close()


class WindowsProcess(ProcessMemory):            # pragma: no cover - exercised on Windows only
    def __init__(self, pid: int):
        super().__init__(pid)
        import ctypes
        from ctypes import wintypes
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.ct, self.wt = ctypes, wintypes
        self.h = self.k.OpenProcess(0x0010 | 0x0020 | 0x0008 | 0x0400, False, self.pid)
        if not self.h:
            raise AccessDenied(f"OpenProcess({pid}) failed (error {ctypes.get_last_error()}): run DFT as the same user or administrator")

    def regions(self) -> list[Region]:
        ct, wt = self.ct, self.wt

        class MBI(ct.Structure):
            _fields_ = [("BaseAddress", ct.c_void_p), ("AllocationBase", ct.c_void_p), ("AllocationProtect", wt.DWORD),
                        ("PartitionId", wt.WORD), ("RegionSize", ct.c_size_t), ("State", wt.DWORD), ("Protect", wt.DWORD),
                        ("Type", wt.DWORD)]
        out, addr, mbi = [], 0, MBI()
        while self.k.VirtualQueryEx(self.h, ct.c_void_p(addr), ct.byref(mbi), ct.sizeof(mbi)):
            base, size = mbi.BaseAddress or 0, mbi.RegionSize
            if mbi.State == 0x1000 and not mbi.Protect & 0x100 and not mbi.Protect & 0x01:
                p = mbi.Protect & 0xFF
                perms = ("r" if p else "-") + ("w" if p in (0x04, 0x08, 0x40, 0x80) else "-") + ("x" if p in (0x10, 0x20, 0x40, 0x80) else "-") + "p"
                out.append(Region(base, base + size, perms, ""))
            addr = base + size
            if addr >= (1 << 47):
                break
        return out

    def read(self, addr: int, size: int) -> bytes | None:
        buf = self.ct.create_string_buffer(size)
        n = self.ct.c_size_t()
        if self.k.ReadProcessMemory(self.h, self.ct.c_void_p(addr), buf, size, self.ct.byref(n)):
            return buf.raw[:n.value]
        return None

    def write(self, addr: int, data: bytes) -> None:
        n = self.ct.c_size_t()
        if not self.k.WriteProcessMemory(self.h, self.ct.c_void_p(addr), data, len(data), self.ct.byref(n)):
            raise OSError(f"WriteProcessMemory failed (error {self.ct.get_last_error()})")

    def close(self) -> None:
        self.k.CloseHandle(self.h)


@dataclass
class Module:
    name: str
    path: str
    base: int
    end: int

    @property
    def size(self) -> int:
        return self.end - self.base


def modules(proc: ProcessMemory) -> list[Module]:
    """Loaded images (executables, libraries, Wine/Proton PE files) with their base address, from the memory map."""
    out: dict[str, Module] = {}
    for r in proc.regions():
        if not r.path or r.path.startswith("[") or r.path.startswith("/memfd:") or r.path.startswith("anon_inode"):
            continue
        path = r.path.replace(" (deleted)", "")
        m = out.get(path)
        if m is None:
            out[path] = Module(os.path.basename(path), path, r.start, r.end)
        else:
            m.base, m.end = min(m.base, r.start), max(m.end, r.end)
    return sorted(out.values(), key=lambda m: m.base)


def find_module(proc: ProcessMemory, name: str) -> Module | None:
    n = name.lower()
    mods = modules(proc)
    return next((m for m in mods if m.name.lower() == n), None) or next((m for m in mods if m.path.lower().endswith(n)), None)


def suspend(pid: int) -> None:
    """Pause every thread of the process (SIGSTOP; Windows: NtSuspendProcess)."""
    if os.name == "nt":                                # pragma: no cover
        import ctypes
        h = ctypes.windll.kernel32.OpenProcess(0x0800, False, pid)
        ctypes.windll.ntdll.NtSuspendProcess(h)
        ctypes.windll.kernel32.CloseHandle(h)
    else:
        os.kill(pid, 19)


def resume(pid: int) -> None:
    if os.name == "nt":                                # pragma: no cover
        import ctypes
        h = ctypes.windll.kernel32.OpenProcess(0x0800, False, pid)
        ctypes.windll.ntdll.NtResumeProcess(h)
        ctypes.windll.kernel32.CloseHandle(h)
    else:
        os.kill(pid, 18)


def open_process(pid: int) -> ProcessMemory:
    return WindowsProcess(pid) if os.name == "nt" else LinuxProcess(pid)


def start_program(argv: list[str]) -> subprocess.Popen:
    """Start a (trusted) program as a child of DFT so that its memory may be scanned under ptrace_scope=1."""
    return subprocess.Popen(argv, stdin=subprocess.DEVNULL, start_new_session=True)


def encode(vtype: str, value) -> bytes:
    if vtype in TYPES:
        return np.array([value], dtype=TYPES[vtype]).tobytes()
    if vtype == "string":
        return str(value).encode("utf-8")
    if vtype == "utf16":
        return str(value).encode("utf-16le")
    if vtype == "bytes":
        return bytes.fromhex(re.sub(r"\s+", "", str(value)))
    raise ValueError(vtype)


def decode(vtype: str, data: bytes, length: int = 0):
    if vtype in TYPES:
        return np.frombuffer(data[:np.dtype(TYPES[vtype]).itemsize], dtype=TYPES[vtype])[0].item()
    if vtype == "string":
        return data.decode("utf-8", "replace")
    if vtype == "utf16":
        return data.decode("utf-16le", "replace")
    return data.hex(" ")


def _pattern(vtype: str, value: str, ignore_case: bool) -> re.Pattern:
    if vtype == "bytes":
        toks = re.findall(r"\?\?|[0-9a-fA-F]{2}", value)
        if not toks:
            raise ValueError("byte pattern must be hex bytes, ?? as wildcard")
        rx = b"".join(b"." if t == "??" else re.escape(bytes.fromhex(t)) for t in toks)
        return re.compile(rx, re.DOTALL)
    raw = encode(vtype, value)
    return re.compile(re.escape(raw), re.IGNORECASE if ignore_case and vtype == "string" else 0)


class Scanner:
    def __init__(self, proc: ProcessMemory, vtype: str = "int32", writable_only: bool = True, aligned: bool = True,
                 path_filter: str = "", max_snapshot_mb: int = 1024, cancelled=None, progress=None,
                 start: int = 0, stop: int = (1 << 64) - 1, executable: bool | None = None, pause: bool = False,
                 float_mode: str = "rounded"):
        if vtype not in TYPES and vtype not in TEXT_TYPES:
            raise ValueError(f"unknown type {vtype}")
        self.proc = proc
        self.vtype = vtype
        self.dtype = np.dtype(TYPES[vtype]) if vtype in TYPES else None
        self.writable_only = writable_only
        self.aligned = aligned
        self.path_filter = path_filter
        self.max_snapshot = max_snapshot_mb << 20
        self.cancelled = cancelled or (lambda: False)
        self.progress = progress or (lambda p, m: None)
        self.addrs = np.zeros(0, dtype=np.uint64)
        self.values: np.ndarray | None = None
        self.snapshot: list[tuple[int, np.ndarray]] | None = None   # unknown-initial-value mode
        self.text_len = 0
        self.scans = 0
        self.start, self.stop = int(start), int(stop)
        self.executable = executable          # None = any, True = only executable regions, False = only non-executable
        self.pause = pause                    # suspend the target while scanning (values cannot change mid-scan)
        self.float_mode = float_mode          # rounded / truncated / exact (tolerance-based)
        self.history: list[tuple] = []        # previous (addrs, values, snapshot) for undo
        self.first: tuple | None = None       # (addrs, values) of the first scan, for "compare to first scan"

    # ---------------------------------------------------------------- helpers
    def _regions(self) -> list[Region]:
        rs = [r for r in self.proc.regions() if r.readable and (r.writable or not self.writable_only)
              and r.end > self.start and r.start < self.stop]
        if self.executable is not None:
            rs = [r for r in rs if ("x" in r.perms) == self.executable]
        rs = [Region(max(r.start, self.start), min(r.end, self.stop), r.perms, r.path) for r in rs]
        if self.path_filter:
            rs = [r for r in rs if self.path_filter.lower() in r.path.lower()]
        return rs

    def _chunks(self):
        regions = self._regions()
        total = sum(r.size for r in regions) or 1
        done = 0
        for r in regions:
            off = r.start
            while off < r.end:
                if self.cancelled():
                    return
                n = min(CHUNK, r.end - off)
                data = self.proc.read(off, n)
                if data:
                    yield off, data
                off += n
                done += n
                self.progress(min(99, done * 100 // total), f"scanning {done >> 20} / {total >> 20} MiB")

    def _numeric_matches(self, base: int, data: bytes, pred):
        s = self.dtype.itemsize
        out_a, out_v = [], []
        shifts = (0,) if self.aligned else range(s)
        for k in shifts:
            n = (len(data) - k) // s
            if n <= 0:
                continue
            arr = np.frombuffer(data, dtype=self.dtype, count=n, offset=k)
            with np.errstate(invalid="ignore"):
                idx = np.nonzero(pred(arr))[0]
            if idx.size:
                out_a.append(base + k + idx.astype(np.uint64) * s)
                out_v.append(arr[idx])
        return out_a, out_v

    def _current(self, addrs: np.ndarray) -> np.ndarray:
        """Current values at addresses (NaN-safe: unreadable -> mask False via returned validity)."""
        s = self.dtype.itemsize
        vals = np.zeros(addrs.size, dtype=self.dtype)
        valid = np.zeros(addrs.size, dtype=bool)
        if not addrs.size:
            return vals, valid
        order = np.argsort(addrs)
        a = addrs[order]
        i = 0
        while i < a.size:
            start = int(a[i])
            j = int(np.searchsorted(a, start + CHUNK, side="left"))
            j = max(j, i + 1)
            end = int(a[j - 1]) + s
            buf = self.proc.read(start, end - start)
            if buf and len(buf) == end - start:
                b = np.frombuffer(buf, dtype=np.uint8)
                offs = (a[i:j] - start).astype(np.int64)
                raw = b[offs[:, None] + np.arange(s)]
                vals[order[i:j]] = raw.copy().view(self.dtype).ravel()
                valid[order[i:j]] = True
            else:                              # span crosses unmapped memory: read each address on its own
                for k in range(i, j):
                    one = self.proc.read(int(a[k]), s)
                    if one and len(one) == s:
                        vals[order[k]] = np.frombuffer(one, dtype=self.dtype)[0]
                        valid[order[k]] = True
            i = j
        return vals, valid

    def _pred(self, mode, v1, v2):
        if mode == "exact":
            if self.dtype.kind == "f":
                text = str(v1)
                dec = len(text.split(".", 1)[1]) if "." in text and "e" not in text.lower() else 0
                v = float(v1)
                if self.float_mode == "rounded":          # like Cheat Engine: 2.5 matches 2.45 .. 2.549999
                    half = 0.5 * 10.0 ** -dec
                    return lambda arr: (arr >= v - half) & (arr < v + half)
                if self.float_mode == "truncated":        # 2.5 matches 2.5 .. 2.5999
                    step = 10.0 ** -dec
                    return lambda arr: (arr >= v) & (arr < v + step) if v >= 0 else (arr <= v) & (arr > v - step)
                tol = abs(v) * 1e-6 + (1e-6 if self.dtype.itemsize == 4 else 1e-12)
                return lambda arr: np.abs(arr - v) <= tol
            return lambda arr: arr == self.dtype.type(v1)
        if mode == "between":
            lo, hi = sorted((float(v1), float(v2)))
            return lambda arr: (arr >= lo) & (arr <= hi)
        if mode == "bigger":
            return lambda arr: arr > self.dtype.type(v1)
        if mode == "smaller":
            return lambda arr: arr < self.dtype.type(v1)
        raise ValueError(f"unknown first-scan mode {mode}")

    # ---------------------------------------------------------------- scans
    def _paused(self, fn):
        if not self.pause:
            return fn()
        suspend(self.proc.pid)
        try:
            return fn()
        finally:
            resume(self.proc.pid)

    def first_scan(self, mode: str = "exact", value=None, value2=None, ignore_case: bool = False) -> int:
        self.history.clear()
        n = self._paused(lambda: self._first_scan(mode, value, value2, ignore_case))
        self.first = (self.addrs.copy(), None if self.values is None else self.values.copy()) if self.snapshot is None else None
        return n

    def _first_scan(self, mode, value, value2, ignore_case) -> int:
        self.scans = 1
        self.snapshot = None
        if self.vtype in TEXT_TYPES:
            if mode != "exact":
                raise ValueError("text and byte scans support exact matching only")
            rx = _pattern(self.vtype, str(value), ignore_case)
            hits = []
            for base, data in self._chunks():
                hits.extend(base + m.start() for m in rx.finditer(data))
                if len(hits) > 5_000_000:
                    break
            self.addrs = np.array(hits, dtype=np.uint64)
            self.text_len = len(encode(self.vtype, value)) if self.vtype != "bytes" else len(re.findall(r"\?\?|[0-9a-fA-F]{2}", value))
            self.values = None
            return int(self.addrs.size)
        if mode == "unknown":
            snap, total = [], 0
            for base, data in self._chunks():
                total += len(data)
                if total > self.max_snapshot:
                    raise MemoryError(f"unknown-value snapshot exceeds {self.max_snapshot >> 20} MiB; narrow the region filter")
                snap.append((base, np.frombuffer(data, dtype=np.uint8).copy()))
            self.snapshot = snap
            self.addrs = np.zeros(0, dtype=np.uint64)
            self.values = None
            return sum(len(d) // self.dtype.itemsize for _, d in snap)
        pred = self._pred(mode, value, value2)
        aa, vv = [], []
        for base, data in self._chunks():
            a, v = self._numeric_matches(base, data, pred)
            aa += a
            vv += v
        self.addrs = np.concatenate(aa) if aa else np.zeros(0, dtype=np.uint64)
        self.values = np.concatenate(vv) if vv else np.zeros(0, dtype=self.dtype)
        return int(self.addrs.size)

    def next_scan(self, mode: str, value=None, value2=None, against: str = "last") -> int:
        """Filter the current results. ``against='first'`` compares with the values of the first scan."""
        self.history.append((self.addrs, self.values, self.snapshot, self.scans))
        if len(self.history) > 20:
            self.history.pop(0)
        return self._paused(lambda: self._next_scan(mode, value, value2, against))

    def undo(self) -> int:
        if not self.history:
            raise ValueError("nothing to undo")
        self.addrs, self.values, self.snapshot, self.scans = self.history.pop()
        return self.count()

    def _next_scan(self, mode, value, value2, against) -> int:
        if self.vtype in TEXT_TYPES:
            keep = []
            want = encode(self.vtype, value) if mode == "exact" and value is not None and self.vtype != "bytes" else None
            for a in self.addrs.tolist():
                cur = self.proc.read(int(a), self.text_len)
                if cur and (want is None or cur == want):
                    keep.append(a)
            self.addrs = np.array(keep, dtype=np.uint64)
            self.scans += 1
            return int(self.addrs.size)
        if self.snapshot is not None:          # first comparison after an unknown-value scan
            s = self.dtype.itemsize
            aa, vv = [], []
            for base, old in self.snapshot:
                if self.cancelled():
                    break
                buf = self.proc.read(base, old.size)
                if not buf or len(buf) != old.size:
                    continue
                n = old.size // s
                o = old[:n * s].view(self.dtype)
                c = np.frombuffer(buf, dtype=self.dtype, count=n)
                m = self._cmp(mode, o, c, value, value2)
                idx = np.nonzero(m)[0]
                aa.append(base + idx.astype(np.uint64) * s)
                vv.append(c[idx])
            self.snapshot = None
            self.addrs = np.concatenate(aa) if aa else np.zeros(0, dtype=np.uint64)
            self.values = np.concatenate(vv) if vv else np.zeros(0, dtype=self.dtype)
        else:
            cur, valid = self._current(self.addrs)
            old = self.values
            if against == "first" and self.first and self.first[1] is not None:
                fa, fv = self.first
                idx = np.searchsorted(fa, self.addrs)               # first-scan addresses are sorted
                idx = np.clip(idx, 0, max(fa.size - 1, 0))
                old = fv[idx] if fa.size else old
            m = self._cmp(mode, old, cur, value, value2) & valid
            self.addrs, self.values = self.addrs[m], cur[m]
        self.scans += 1
        return int(self.addrs.size)

    def _cmp(self, mode, old, cur, v1, v2):
        with np.errstate(invalid="ignore", over="ignore"):
            if mode == "exact":
                return self._pred("exact", v1, None)(cur)
            if mode == "between":
                return self._pred("between", v1, v2)(cur)
            if mode == "changed":
                return cur != old
            if mode in ("unchanged", "same_as_first"):
                return cur == old
            if mode == "increased":
                return cur > old
            if mode == "decreased":
                return cur < old
            if mode in ("bigger", "smaller"):
                return self._pred(mode, v1, None)(cur)
            if mode in ("increased_by", "decreased_by"):
                d = cur.astype(np.float64) - old.astype(np.float64)
                if mode == "decreased_by":
                    d = -d
                if self.dtype.kind == "f":                     # floats: allow rounding noise
                    return np.abs(d - float(v1)) <= abs(float(v1)) * 1e-5 + 1e-6
                return d == float(v1)
        raise ValueError(f"unknown next-scan mode {mode}")

    # ---------------------------------------------------------------- results / edit
    def count(self) -> int:
        if self.snapshot is not None:
            return sum(d.size // self.dtype.itemsize for _, d in self.snapshot)
        return int(self.addrs.size)

    def results(self, limit: int = 1000) -> list[dict]:
        a = self.addrs[:limit]
        if self.vtype in TEXT_TYPES:
            out = []
            for x in a.tolist():
                cur = self.proc.read(int(x), self.text_len) or b""
                out.append({"address": int(x), "value": decode(self.vtype, cur)})
            return out
        cur, valid = self._current(a)
        prev = self.values[:limit] if self.values is not None else cur
        return [{"address": int(x), "value": cur[i].item() if valid[i] else None, "previous": prev[i].item()}
                for i, x in enumerate(a.tolist())]

    def write_value(self, addr: int, value) -> None:
        self.proc.write(int(addr), encode(self.vtype, value))

    def read_value(self, addr: int):
        n = self.dtype.itemsize if self.dtype is not None else max(self.text_len, 16)
        data = self.proc.read(int(addr), n)
        return decode(self.vtype, data) if data else None


def hexdump(proc: ProcessMemory, addr: int, size: int = 256) -> list[dict]:
    data = proc.read(addr, size) or b""
    return [{"address": addr + i, "hex": data[i:i + 16].hex(" "),
             "ascii": "".join(chr(c) if 32 <= c < 127 else "." for c in data[i:i + 16])} for i in range(0, len(data), 16)]


def write_raw(proc: ProcessMemory, addr: int, data: bytes) -> None:
    proc.write(addr, data)


_ = struct  # struct kept for plugin authors packing custom types
