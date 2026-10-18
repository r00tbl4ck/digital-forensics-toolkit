"""Run untrusted-input parsers in a resource-limited child process.

The child process gets an address-space and CPU limit (POSIX), refuses to
gain privileges (PR_SET_NO_NEW_PRIVS on Linux) and has Python's socket
API disabled, so parser libraries cannot open network connections. A
crash, hang or memory exhaustion in a parser therefore cannot take down
the workstation or the case database.
"""
from __future__ import annotations

import os
import queue
import sys
import time
import traceback


def _apply_limits(mem_mb: int, cpu_s: int) -> None:
    try:
        import resource
        if mem_mb:
            b = mem_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (b, b))
        if cpu_s:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass
    if sys.platform.startswith("linux"):
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        except Exception:
            pass


def _block_network(allow: bool) -> None:
    if allow:
        return
    import socket

    class _Blocked(socket.socket):
        def __init__(self, *a, **k):
            raise PermissionError("network access is disabled inside the DFT parser sandbox")

    socket.socket = _Blocked  # type: ignore[misc]
    socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(PermissionError("network disabled in sandbox"))  # type: ignore


def _child_main():
    """Child entry: read a pickled job from stdin, write JSON-line messages to a private fd."""
    import json
    import pickle
    proto = os.fdopen(os.dup(1), "w", buffering=1)
    os.dup2(2, 1)  # anything the parser prints goes to stderr, not the protocol channel
    job = pickle.loads(sys.stdin.buffer.read())
    _apply_limits(job["mem_mb"], job["cpu_s"])
    _block_network(job["allow_net"])

    def send(kind, a=None, b=None):
        proto.write(json.dumps([kind, a, b], default=str) + "\n")
        proto.flush()

    try:
        mod_name, fn_name = job["target"]
        import importlib
        fn = getattr(importlib.import_module(mod_name), fn_name)
        res = fn(*job["args"], progress=lambda pct, msg="": send("progress", pct, msg), **job["kwargs"])
        send("result", res)
    except MemoryError:
        send("error", "parser exceeded the sandbox memory limit")
    except BaseException as exc:  # noqa: BLE001
        send("error", f"{type(exc).__name__}: {exc}", traceback.format_exc())


def run_sandboxed(target_spec: tuple[str, str], args=(), kwargs=None, progress=None, cancelled=None,
                  mem_mb: int = 8192, cpu_s: int = 7200, timeout: float | None = None,
                  allow_network: bool = False):
    """Call ``module.function(*args, progress=cb, **kwargs)`` in a child interpreter."""
    import json
    import pickle
    import subprocess
    import threading
    from pathlib import Path

    pkg_root = str(Path(__file__).resolve().parents[2])
    env = dict(os.environ)
    env["PYTHONPATH"] = pkg_root + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    job = pickle.dumps({"target": target_spec, "args": list(args), "kwargs": kwargs or {}, "mem_mb": mem_mb,
                        "cpu_s": cpu_s, "allow_net": allow_network})
    proc = subprocess.Popen([sys.executable, "-m", "dft.core.sandbox"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, cwd=pkg_root)
    proc.stdin.write(job)
    proc.stdin.close()
    msgs: queue.Queue = queue.Queue()
    stderr_tail: list[bytes] = []

    def reader():
        for line in proc.stdout:
            try:
                msgs.put(json.loads(line))
            except ValueError:
                pass
        msgs.put(None)

    def err_reader():
        for line in proc.stderr:
            stderr_tail.append(line)
            del stderr_tail[:-40]

    threading.Thread(target=reader, daemon=True).start()
    threading.Thread(target=err_reader, daemon=True).start()
    start = time.monotonic()
    try:
        while True:
            try:
                m = msgs.get(timeout=0.2)
            except queue.Empty:
                if cancelled and cancelled():
                    proc.kill()
                    from dft.core.errors import AnalysisCancelled
                    raise AnalysisCancelled("analysis cancelled by user")
                if timeout and time.monotonic() - start > timeout:
                    proc.kill()
                    raise TimeoutError("sandboxed parser timed out")
                continue
            if m is None:
                proc.wait(timeout=10)
                tail = b"".join(stderr_tail).decode(errors="replace")[-2000:]
                raise RuntimeError(f"sandboxed parser terminated unexpectedly (exit code {proc.returncode}); "
                                   f"possible crash or resource-limit violation. {tail}")
            kind, a, b = m
            if kind == "progress":
                if progress:
                    progress(a, b)
            elif kind == "result":
                return a
            else:
                raise RuntimeError(a + (("\n" + b) if b else ""))
    finally:
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()


def sandbox_supported() -> bool:
    return os.name == "posix"


if __name__ == "__main__":
    _child_main()
