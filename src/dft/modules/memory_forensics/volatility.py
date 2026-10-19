"""Volatility 3 integration (subprocess, JSON renderer).

DFT never fabricates memory-analysis output: every row shown comes from a
Volatility 3 plugin run. When Volatility or the required symbol tables are
unavailable the failure is reported verbatim.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from dft.core.safety import open_readonly

PLUGIN_SETS = {
    "windows": ["windows.info.Info", "windows.pslist.PsList", "windows.pstree.PsTree", "windows.psscan.PsScan",
                "windows.cmdline.CmdLine", "windows.dlllist.DllList", "windows.netscan.NetScan", "windows.malfind.Malfind",
                "windows.svcscan.SvcScan", "windows.handles.Handles", "windows.registry.hivelist.HiveList",
                "windows.filescan.FileScan", "windows.sessions.Sessions"],
    "linux": ["linux.pslist.PsList", "linux.pstree.PsTree", "linux.psaux.PsAux", "linux.bash.Bash", "linux.lsmod.Lsmod",
              "linux.malfind.Malfind", "linux.sockstat.Sockstat", "linux.check_syscall.Check_syscall", "linux.elfs.Elfs",
              "linux.envars.Envars"],
    "mac": ["mac.pslist.PsList", "mac.pstree.PsTree", "mac.bash.Bash", "mac.lsmod.Lsmod", "mac.netstat.Netstat", "mac.malfind.Malfind"],
}
DEFAULT_PLUGINS = {
    "windows": ["windows.info.Info", "windows.pslist.PsList", "windows.psscan.PsScan", "windows.cmdline.CmdLine",
                "windows.netscan.NetScan", "windows.malfind.Malfind", "windows.svcscan.SvcScan"],
    "linux": ["banners.Banners", "linux.pslist.PsList", "linux.psaux.PsAux", "linux.bash.Bash", "linux.lsmod.Lsmod", "linux.malfind.Malfind",
              "linux.sockstat.Sockstat"],
    "mac": ["mac.pslist.PsList", "mac.bash.Bash", "mac.lsmod.Lsmod", "mac.netstat.Netstat"],
}


def vol_command() -> list[str] | None:
    """Locate Volatility 3: the `vol` script next to the interpreter, then PATH."""
    cand = Path(sys.executable).with_name("vol")
    if cand.exists():
        return [str(cand)]
    p = shutil.which("vol") or shutil.which("vol3") or shutil.which("volatility3")
    return [p] if p else None


def vol_version() -> str | None:
    try:
        import importlib.metadata
        return importlib.metadata.version("volatility3")
    except Exception:
        return None


def available_plugins() -> list[str]:
    """Plugins registered in the installed Volatility 3 framework."""
    try:
        import volatility3.framework as fw
        from volatility3.framework import interfaces
        fw.require_interface_version(*fw.constants.REQUIRED_INTERFACE_VERSION) if hasattr(fw.constants, "REQUIRED_INTERFACE_VERSION") else None
        fw.import_files(__import__("volatility3.plugins", fromlist=["x"]), True)
        names = []
        for cls in fw.class_subclasses(interfaces.plugins.PluginInterface):
            mod = cls.__module__.replace("volatility3.plugins.", "").replace("volatility3.framework.plugins.", "")
            names.append(f"{mod}.{cls.__name__}")
        return sorted(set(names))
    except Exception:
        return []


def identify_memory(path: Path) -> dict:
    """Identify the container format of a memory image from its header."""
    with open_readonly(path) as fh:
        head = fh.read(4096)
    size = path.stat().st_size
    info = {"size": size, "format": "raw (no recognised header)"}
    if head[:4] == b"EMiL":
        info["format"] = "LiME"
    elif head[:4] == b"\x7fELF":
        info["format"] = "ELF core / VMware-QEMU ELF dump"
    elif head[:8] in (b"PAGEDUMP", b"PAGEDU64"):
        info["format"] = "Windows crash dump (" + ("64-bit" if head[:8] == b"PAGEDU64" else "32-bit") + ")"
    elif head[:4].lower() in (b"hibr", b"wake", b"rstr"):
        info["format"] = "Windows hibernation file (requires conversion / layer support)"
    elif head[:4] == b"\xd2\xbe\xd2\xbe" or head[:4] == b"\xd3\xbe\xd2\xbe":
        info["format"] = "VMware snapshot (.vmss/.vmsn - requires matching .vmem)"
    elif head[:4] == b"\x51\x45\x56\x4d":
        info["format"] = "QEMU savevm"
    elif head[:6] == b"AVMI\x00\x00" or head[:4] == b"MDMP":
        info["format"] = "Minidump (process dump - limited Volatility support)"
    info["page_aligned"] = size % 4096 == 0
    return info


def guess_os(path: Path, scan_bytes: int = 512 << 20) -> str | None:
    """Heuristically guess the OS by scanning for kernel markers. Returns None if undetermined."""
    markers = {
        "linux": [b"Linux version ", b"\x00swapper/0\x00"],
        "windows": ["ntoskrnl.exe".encode("utf-16-le"), b"\\SystemRoot\\system32\\ntoskrnl.exe", "\\Windows\\System32".encode("utf-16-le")],
        "mac": [b"Darwin Kernel Version"],
    }
    hits = {k: 0 for k in markers}
    with open_readonly(path) as fh:
        read = 0
        tail = b""
        while read < scan_bytes:
            chunk = fh.read(8 << 20)
            if not chunk:
                break
            buf = tail + chunk
            for os_, ms in markers.items():
                for m in ms:
                    hits[os_] += buf.count(m)
            tail = chunk[-64:]
            read += len(chunk)
    best = max(hits, key=hits.get)
    return best if hits[best] else None


def flatten(rows: list, depth: int = 0) -> list[dict]:
    out = []
    for r in rows or []:
        children = r.get("__children") or []
        d = {k: v for k, v in r.items() if k != "__children"}
        if depth:
            d["_depth"] = depth
        out.append(d)
        out.extend(flatten(children, depth + 1))
    return out


def run_plugin(image: Path, plugin: str, out_dir: Path, offline: bool = True, symbol_dirs: list[str] | None = None,
               timeout: int = 3600, extra_args: list[str] | None = None, cancelled=None) -> dict:
    """Run one plugin; return {plugin, ok, rows, error, seconds, command}."""
    cmd = vol_command()
    if not cmd:
        return {"plugin": plugin, "ok": False, "rows": [], "error": "Volatility 3 not installed (pip install volatility3)", "seconds": 0}
    out_dir.mkdir(parents=True, exist_ok=True)
    args = cmd + ["-q", "-r", "json", "-f", str(image), "-o", str(out_dir)]
    if offline:
        args.append("--offline")
    if symbol_dirs:
        args += ["-s", ";".join(symbol_dirs)]
    args.append(plugin)
    args += extra_args or []
    t0 = time.monotonic()
    env = dict(os.environ, PYTHONWARNINGS="ignore")
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(out_dir))
    try:
        while True:
            try:
                stdout, stderr = proc.communicate(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if (cancelled and cancelled()) or time.monotonic() - t0 > timeout:
                    proc.kill()
                    proc.communicate()
                    why = "cancelled" if cancelled and cancelled() else f"timed out after {timeout}s"
                    return {"plugin": plugin, "ok": False, "rows": [], "error": why, "seconds": round(time.monotonic() - t0, 1), "command": args}
    finally:
        if proc.poll() is None:
            proc.kill()
    secs = round(time.monotonic() - t0, 1)
    err = stderr.decode("utf-8", "replace").strip()
    try:
        data = json.loads(stdout.decode("utf-8", "replace") or "null")
    except json.JSONDecodeError:
        data = None
    if proc.returncode != 0 or data is None:
        lines = [ln for ln in err.splitlines() if ln.strip() and not ln.startswith("Volatility 3 Framework")]
        msg = "\n".join(lines[-12:]) or f"exit code {proc.returncode}"
        return {"plugin": plugin, "ok": False, "rows": [], "error": msg, "seconds": secs, "command": args}
    return {"plugin": plugin, "ok": True, "rows": flatten(data if isinstance(data, list) else [data]), "error": "", "seconds": secs, "command": args}
