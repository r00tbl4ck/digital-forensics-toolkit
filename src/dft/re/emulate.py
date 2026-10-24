"""Emulation-based dynamic analysis (Mandiant Speakeasy on the Unicorn CPU emulator).

The sample's instructions are interpreted by a CPU emulator inside an emulated
Windows user/kernel environment; it is never executed natively, and its
network calls receive canned responses from the emulator (no real traffic).
Coverage is partial by nature: unsupported APIs and anti-emulation checks can
stop a run early, and every such stop is reported.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from dft.core.safety import make_readonly

CATEGORY = {"api": "api", "process_create": "process", "mem_alloc": "memory", "mem_write": "memory", "mem_read": "memory",
            "mem_protect": "memory", "mem_free": "memory", "module_load": "module", "thread_create": "memory",
            "thread_inject": "memory", "file_create": "file", "file_open": "file", "file_read": "file", "file_write": "file",
            "file_delete": "file", "directory_create": "file", "directory_delete": "file", "reg_open_key": "registry",
            "reg_create_key": "registry", "reg_read_value": "registry", "reg_write_value": "registry",
            "reg_list_subkeys": "registry", "reg_delete_key": "registry", "reg_delete_value": "registry",
            "net_dns": "network", "net_traffic": "network", "net_http": "network", "exception": "exception"}


class EmulatorUnavailable(RuntimeError):
    pass


def available() -> tuple[bool, str]:
    try:
        import speakeasy  # noqa: F401
        from speakeasy.version import __version__ as v
        return True, f"speakeasy {v}"
    except ImportError:
        return False, "Speakeasy is not installed (pip install speakeasy-emulator)"
    except Exception as exc:          # pragma: no cover
        return False, f"Speakeasy failed to load: {exc}"


def _target(ev: dict) -> tuple[str, str]:
    e = ev["event"]
    if e == "api":
        args = ev.get("args") or []
        disp = [a.get("display", "") for a in args]
        first_str = next((a.get("display") for a in args if a.get("type") in ("str", "wstr", "text") and a.get("display")), "")
        return first_str or ", ".join(d for d in disp if d)[:300], ""
    if e == "process_create":
        return ev.get("command_line") or ev.get("path", ""), str(ev.get("pid") or "")
    if e.startswith("reg_"):
        return ev.get("path", ""), str(ev.get("value_name") or "")
    if e.startswith(("file_", "directory_")):
        return ev.get("path", ""), str(ev.get("size") or "")
    if e == "net_dns":
        return ev.get("query", ""), str(ev.get("response") or "")
    if e == "net_http":
        return ev.get("server", ""), str(ev.get("port") or "")
    if e == "net_traffic":
        return ev.get("server", "") or ev.get("ip", ""), str(ev.get("port") or "")
    if e in ("mem_alloc", "mem_protect"):
        return f"{ev.get('path', '')} @ {ev.get('base')}", str(ev.get("permissions") or "")
    if e in ("mem_write", "mem_read", "mem_free"):
        return f"{ev.get('path', '')} @ {ev.get('base')}", str(ev.get("size") or "")
    if e in ("thread_create", "thread_inject"):
        return f"{ev.get('path', '')} start {ev.get('start_address')}", str(ev.get("pid") or "")
    if e == "module_load":
        return ev.get("path", "") or ev.get("name", ""), str(ev.get("base") or "")
    if e == "exception":
        return str(ev.get("code") or ev.get("type") or ""), str(ev.get("pc") or "")
    return json.dumps({k: v for k, v in ev.items() if k not in ("pos", "event")})[:300], ""


def normalise(report: dict) -> tuple[list[dict], list[dict]]:
    """Speakeasy JSON report -> (normalised events, run summaries)."""
    events, runs = [], []
    seq = 0
    for i, run in enumerate(report.get("runs") or []):
        err = run.get("error")
        runs.append({"run": i, "type": run.get("type"), "start": run.get("start_address"), "pid": run.get("pid"),
                     "instructions": run.get("instruction_count"), "api_calls": run.get("api_call_count"),
                     "return_value": run.get("return_value"), "dynamic_code_regions": len(run.get("dynamic_code") or []),
                     "dropped_files": len(run.get("dropped_files") or []),
                     "stopped_by": (f"{err.get('type')}: {err.get('instruction') or ''} @ {err.get('pc')}" if isinstance(err, dict)
                                    else (str(err) if err else ""))})
        for ev in run.get("events") or []:
            pos = ev.get("pos") or {}
            tgt, val = _target(ev)
            details = {k: v for k, v in ev.items() if k not in ("pos",)}
            if ev["event"] == "api" and "mutex" in ev.get("api_name", "").lower():
                name = next((a.get("display") for a in ev.get("args") or [] if (a.get("name") or "").lower() in ("lpname", "name")), None)
                if name:
                    details["name"] = name
            if ev["event"] == "mem_write" and ev.get("pid") and ev.get("pid") != run.get("pid"):
                details["target_pid"] = ev.get("pid")
            events.append({"seq": seq, "run": i, "time": None, "tick": pos.get("tick"), "pid": pos.get("pid"), "tid": pos.get("tid"),
                           "pc": pos.get("pc"), "category": CATEGORY.get(ev["event"], "other"), "event": ev["event"],
                           "api": ev.get("api_name"), "target": tgt, "value": val, "details": details})
            seq += 1
        for dc in run.get("dynamic_code") or []:
            events.append({"seq": seq, "run": i, "time": None, "tick": None, "pid": run.get("pid"), "tid": None, "pc": dc.get("base"),
                           "category": "memory", "event": "dynamic_code", "api": None,
                           "target": f"dynamic code @ {dc.get('base')}", "value": str(dc.get("size") or ""), "details": dc})
            seq += 1
    return events, runs


def emulate(path: str | Path, workdir: str | Path, *, timeout: int = 60, api_limit: int = 10000, instructions: int = 0,
            run_exports: bool = True, run_children: bool = True, shellcode_arch: str | None = None, shellcode_offset: int = 0,
            save_dropped: bool = True, save_dynamic_code: bool = True, cancelled=None) -> dict:
    ok, why = available()
    if not ok:
        raise EmulatorUnavailable(why)
    from speakeasy import Speakeasy
    from speakeasy.config import SpeakeasyConfig, get_default_config_dict
    from speakeasy.version import __version__ as version
    import threading

    cfg = get_default_config_dict()
    cfg["limits"].update(per_run_time=max(1, int(timeout)), total_time=max(1, int(timeout)) * 3, api_calls=int(api_limit),
                         instructions=int(instructions))
    cfg["runs"].update(exports=bool(run_exports), children=bool(run_children))
    config = SpeakeasyConfig.model_validate(cfg)
    stop = threading.Event()
    se = Speakeasy(config=config, exit_event=stop, auto_mount=False)
    watcher = None
    if cancelled:
        def watch():
            while not stop.is_set():
                if cancelled():
                    stop.set()
                    break
                stop.wait(0.5)
        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
    p = Path(path)
    errors = []
    try:
        if shellcode_arch:
            addr = se.load_shellcode(str(p), shellcode_arch)
            se.run_shellcode(addr, offset=int(shellcode_offset))
        else:
            mod = se.load_module(str(p))
            se.run_module(mod)
    except Exception as exc:          # emulator stopped: report what was captured so far, plus the reason
        errors.append(f"emulation stopped: {type(exc).__name__}: {exc}")
    finally:
        stop.set()
    try:
        report = json.loads(se.get_json_report())
    except Exception as exc:
        raise RuntimeError(f"emulator produced no report: {exc}; {errors}") from exc
    events, runs = normalise(report)
    out = Path(workdir)
    dropped = []
    if save_dropped:
        try:
            for f in se.get_dropped_files() or []:
                data = f.get_contents() if hasattr(f, "get_contents") else getattr(f, "data", None)
                if hasattr(data, "getvalue"):
                    data = data.getvalue()
                if not isinstance(data, (bytes, bytearray)):
                    continue
                data = bytes(data)
                if not data:
                    continue
                sha = hashlib.sha256(data).hexdigest()
                d = out / "dropped"
                d.mkdir(parents=True, exist_ok=True)
                fp = d / f"{sha[:16]}_{Path(str(getattr(f, 'path', 'file')).replace(chr(92), '/')).name or 'file'}"
                if not fp.exists():
                    fp.write_bytes(data)
                    make_readonly(fp)
                dropped.append({"emulated_path": str(getattr(f, "path", "")), "size": len(data), "sha256": sha, "file": str(fp)})
        except Exception as exc:
            errors.append(f"dropped files not saved: {type(exc).__name__}: {exc}")
    dyn = []
    if save_dynamic_code:
        try:
            d = out / "dynamic_code"
            for tag, base, size, _free, _proc, data in se.get_memory_dumps():
                if tag and "emu.dynamic" not in str(tag) and "virtualalloc" not in str(tag).lower():
                    continue
                if not data or not any(data):
                    continue
                d.mkdir(parents=True, exist_ok=True)
                fp = d / f"mem_{base:x}_{size:x}.bin"
                fp.write_bytes(data)
                make_readonly(fp)
                dyn.append({"tag": str(tag), "base": f"0x{base:x}", "size": size, "sha256": hashlib.sha256(data).hexdigest(),
                            "file": str(fp)})
                if len(dyn) >= 64:
                    break
        except Exception as exc:
            errors.append(f"memory regions not saved: {type(exc).__name__}: {exc}")
    for e in report.get("errors") or []:
        errors.append(f"{e.get('type')}: {e.get('context_summary') or e}")
    sample_pid = report["processes"][0]["pid"] if report.get("processes") else None
    return {"engine": f"speakeasy {version}", "arch": report.get("arch"), "file_type": report.get("file_type"),
            "sample_pid": sample_pid, "events": events, "runs": runs, "dropped": dropped, "memory_regions": dyn,
            "errors": errors, "strings": report.get("strings") or {}, "runtime_s": report.get("emulation_total_runtime")}
