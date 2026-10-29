"""Ghidra headless bridge: auto-analysis and decompilation.

Ghidra imports a *copy* of the sample into a per-sample project cached under
``$DFT_HOME/ghidra/<sha256>``; the first run analyses the program and decompiles
up to ``max_functions`` functions, later calls decompile individual functions
on demand without re-analysing. Ghidra performs static analysis only.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from dft.core.config import data_home as dft_home
from dft.core.hashing import hash_file

SCRIPT_DIR = Path(__file__).parent / "ghidra_scripts"
CANDIDATES = ("/opt/ghidra", "/usr/share/ghidra", "/usr/lib/ghidra", "/opt/ghidra_*", "C:/ghidra", "C:/Program Files/ghidra")


class GhidraUnavailable(RuntimeError):
    pass


def find_ghidra(settings: dict | None = None) -> Path | None:
    import glob
    opts = []
    if settings and settings.get("ghidra_install_dir"):
        opts.append(settings["ghidra_install_dir"])
    if os.environ.get("GHIDRA_INSTALL_DIR"):
        opts.append(os.environ["GHIDRA_INSTALL_DIR"])
    for c in CANDIDATES:
        opts.extend(sorted(glob.glob(c), reverse=True))
    for o in opts:
        p = Path(o)
        exe = p / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        if exe.exists():
            return p
    return None


def version(settings: dict | None = None) -> str | None:
    g = find_ghidra(settings)
    if not g:
        return None
    try:
        for line in (g / "Ghidra" / "application.properties").read_text().splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def _headless(settings) -> Path:
    g = find_ghidra(settings)
    if not g:
        raise GhidraUnavailable("Ghidra not found. Install Ghidra (https://ghidra-sre.org) and set the setting "
                                "'ghidra_install_dir' or the GHIDRA_INSTALL_DIR environment variable.")
    if not shutil.which("java") and not os.environ.get("JAVA_HOME"):
        raise GhidraUnavailable("Ghidra needs a Java runtime (JDK 21+) on PATH or JAVA_HOME")
    return g / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")


def project_dir(sha256: str) -> Path:
    d = dft_home() / "ghidra" / sha256
    d.mkdir(parents=True, exist_ok=True)
    return d


def ghidra_location(proj: Path) -> str:
    """Project folder path as handed to Ghidra.

    Ghidra rejects project paths with any element starting with '.', and DFT's data
    folder is usually ~/.local/share/dft. In that case a private symlink without
    dots (in $XDG_RUNTIME_DIR, mode 0700, or a fresh private temp folder) points
    at the real project folder, so projects still live in the DFT data folder.
    """
    proj = Path(proj).resolve()
    if not any(part.startswith(".") for part in proj.parts):
        return str(proj)
    import os
    import tempfile
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not (base and Path(base).is_dir() and os.stat(base).st_uid == os.getuid() and (os.stat(base).st_mode & 0o077) == 0
            and not any(part.startswith(".") for part in Path(base).parts)):
        base = tempfile.mkdtemp(prefix="dft-ghidra-")      # private (0700) and dot-free
    link = Path(base) / "dft-ghidra-projects"
    target = proj.parent
    if link.is_symlink() and Path(os.readlink(link)) != target:
        link.unlink()
    if not link.is_symlink():
        if link.exists():
            raise RuntimeError(f"{link} exists and is not DFT's symlink; remove it to use Ghidra")
        link.symlink_to(target, target_is_directory=True)
    return str(link / proj.name)


def _run(cmd: list[str], timeout: int, cancelled=None, progress=None) -> str:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                            start_new_session=True)
    lines: list[str] = []
    import threading
    import time

    def reader():
        for line in proc.stdout:          # type: ignore[union-attr]
            lines.append(line.rstrip())
            if progress and ("Analyzing" in line or "ANALYZING" in line or "Decompil" in line):
                progress(None, line.strip()[:120])
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    start = time.monotonic()
    while proc.poll() is None:
        if (cancelled and cancelled()) or time.monotonic() - start > timeout:
            proc.kill()
            proc.wait()
            raise TimeoutError("Ghidra run cancelled" if cancelled and cancelled() else f"Ghidra exceeded {timeout}s")
        time.sleep(0.25)
    t.join(5)
    log = "\n".join(lines)
    if proc.returncode != 0:
        raise RuntimeError(f"Ghidra exited with code {proc.returncode}:\n" + "\n".join(lines[-25:]))
    return log


def _read_jsonl(path: Path) -> tuple[dict, list[dict]]:
    meta, funcs = {}, []
    if not path.exists():
        return meta, funcs
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            if not line.strip():
                continue
            d = json.loads(line)
            if i == 0 and "program" in d:
                meta = d
            else:
                funcs.append(d)
    return meta, funcs


def analyze(path: str | Path, settings: dict | None = None, max_functions: int = 500, per_function_timeout: int = 30,
            timeout: int = 3600, cancelled=None, progress=None) -> dict:
    """Import + auto-analyse (once per sample) and decompile up to ``max_functions`` functions."""
    settings = settings or {}
    exe = _headless(settings)
    p = Path(path)
    sha = hash_file(p, ["sha256"])["sha256"]
    proj = project_dir(sha)
    out = proj / "export.jsonl"
    if out.exists() and (proj / "DFT.gpr").exists():
        meta, funcs = _read_jsonl(out)
        return {"sha256": sha, "project": str(proj), "cached": True, "meta": meta, "functions": funcs, "log": ""}
    for leftover in ("DFT.gpr", "DFT.rep", "DFT.lock", "DFT.lock~"):
        q = proj / leftover
        if q.is_dir():
            shutil.rmtree(q, ignore_errors=True)
        elif q.exists():
            q.unlink()
    cmd = [str(exe), ghidra_location(proj), "DFT", "-import", str(p), "-scriptPath", str(SCRIPT_DIR),
           "-postScript", "DftExport.java", str(out), str(max_functions), str(per_function_timeout),
           "-analysisTimeoutPerFile", str(max(60, timeout - 120))]
    log = _run(cmd, timeout, cancelled, progress)
    meta, funcs = _read_jsonl(out)
    if not meta:
        raise RuntimeError("Ghidra finished but produced no export; log tail:\n" + "\n".join(log.splitlines()[-25:]))
    return {"sha256": sha, "project": str(proj), "cached": False, "meta": meta, "functions": funcs, "log": log[-20000:]}


def decompile(sha256: str, addresses: list[int], settings: dict | None = None, per_function_timeout: int = 60,
              timeout: int = 600, cancelled=None) -> list[dict]:
    """Decompile specific functions from an already-analysed project (no re-analysis)."""
    exe = _headless(settings or {})
    proj = project_dir(sha256)
    if not (proj / "DFT.gpr").exists():
        raise RuntimeError("sample has not been analysed with Ghidra yet")
    # cached results first
    cache = proj / "decompiled.json"
    known = json.loads(cache.read_text()) if cache.exists() else {}
    want = [a for a in addresses if str(a) not in known]
    if want:
        out = proj / "ondemand.jsonl"
        out.unlink(missing_ok=True)
        prog = _program_name(proj)
        cmd = [str(exe), ghidra_location(proj), "DFT", "-process", prog, "-noanalysis", "-readOnly", "-scriptPath", str(SCRIPT_DIR),
               "-postScript", "DftExport.java", str(out), "0", str(per_function_timeout), ",".join(f"{a:x}" for a in want)]
        _run(cmd, timeout, cancelled)
        _, funcs = _read_jsonl(out)
        for f in funcs:
            known[str(f["entry"])] = f
        cache.write_text(json.dumps(known))
    return [known[str(a)] for a in addresses if str(a) in known]


def _program_name(proj: Path) -> str:
    meta, _ = _read_jsonl(proj / "export.jsonl")
    if meta.get("program"):
        return meta["program"]
    raise RuntimeError("cannot determine the Ghidra program name for this project")
