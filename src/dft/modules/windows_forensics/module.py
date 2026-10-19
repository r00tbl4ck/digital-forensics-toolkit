"""Windows forensics modules: EVTX, registry, file artifacts and full-volume triage."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

from dft.core.safety import open_readonly
from dft.modules.threat_intelligence.ioc import extract_iocs
from dft.modules.windows_forensics import artifacts as A
from dft.plugins.base import Dependency, ForensicModule, Option

SRC = "windows"


class _Collector:
    """Accumulates rows per table across many artifact files."""

    def __init__(self, r):
        self.r = r
        self.tables: dict[str, list] = defaultdict(list)
        self.counts = Counter()

    def flush(self):
        for name, rows in self.tables.items():
            self.r.add_table(name, rows)


# ------------------------------------------------------------ EVTX
def process_evtx(path: Path, col: _Collector, max_records: int | None, ctx=None):
    from dft.modules.windows_forensics.evtx import interpret, iter_evtx, stamp
    r = col.r
    errors: list[str] = []
    fails = Counter()
    n = 0
    for rec in iter_evtx(path, max_records, errors):
        n += 1
        if ctx and n % 2000 == 0:
            ctx.check_cancel()
            ctx.progress(50, f"{path.name}: {n} records")
        it = interpret(rec)
        st = stamp(rec)
        row = {"time": st.iso(), "event_id": rec["event_id"], "channel": rec["channel"], "provider": rec["provider"], "computer": rec["computer"],
               "record_id": rec["record_id"], "category": it["category"], "description": it["description"], "severity": it["severity"],
               "flags": ",".join(it["flags"]), "user_sid": rec["user_sid"], "file": path.name,
               "data": "; ".join(f"{k}={v}" for k, v in rec["data"].items())[:2000]}
        col.tables["evtx_events"].append(row)
        col.counts[(rec["channel"], rec["event_id"])] += 1
        if it["category"] != "other" or it["flags"]:
            r.add_event(st, f"{SRC}.evtx", f"{rec['channel']}:{rec['event_id']}", it["category"], it["description"],
                        f"{path.name} record {rec['record_id']}")
        if rec["event_id"] in (4624, 4625):
            col.tables["logons"].append({"time": st.iso(), "result": "success" if rec["event_id"] == 4624 else "failure",
                                         "user": f"{rec['data'].get('TargetDomainName', '')}\\{rec['data'].get('TargetUserName', '')}",
                                         "logon_type": rec["data"].get("LogonType"), "source_ip": rec["data"].get("IpAddress"),
                                         "workstation": rec["data"].get("WorkstationName"), "auth": rec["data"].get("AuthenticationPackageName"),
                                         "process": rec["data"].get("ProcessName")})
            if rec["event_id"] == 4625:
                fails[(rec["data"].get("TargetUserName", ""), rec["data"].get("IpAddress", ""))] += 1
        if it["severity"] in ("medium", "high") or it["flags"]:
            r.add_finding(it["label"], f"{st.iso()} {it['description']}", it["severity"], "extracted" if not it["flags"] else "interpretation",
                          event_id=rec["event_id"], record_id=rec["record_id"], file=path.name, flags=it["flags"])
        if rec["event_id"] in (4688, 4104, 7045, 1116) or it["flags"]:
            for i in extract_iocs(" ".join(rec["data"].values()), include_private=False, limit=50):
                r.add_ioc(i["type"], i["value"], f"{path.name} event {rec['event_id']} record {rec['record_id']}")
        if rec["data"].get("IpAddress") and rec["data"]["IpAddress"] not in ("-", "::1", "127.0.0.1"):
            from dft.modules.threat_intelligence.ioc import classify_ip
            if classify_ip(rec["data"]["IpAddress"]) in ("public", "documentation"):
                r.add_ioc("ipv4" if "." in rec["data"]["IpAddress"] else "ipv6", rec["data"]["IpAddress"], f"logon source in {path.name}")
    for (user, ip), c in fails.items():
        if c >= 10:
            r.add_finding("Possible password brute force", f"{c} failed logons for '{user}' from {ip or 'unknown'}", "high", "interpretation",
                          user=user, source=ip, failures=c)
    if errors:
        r.warnings.append(f"{path.name}: {len(errors)} corrupt record(s) skipped")
    col.counts["evtx_records"] += n
    return n


# ------------------------------------------------------------ registry
def process_hive(path: Path, col: _Collector):
    from dft.modules.windows_forensics.registry import analyze_hive
    r = col.r
    res = analyze_hive(path)
    t = res["hive_type"]
    col.counts[f"hive:{t}"] += 1
    for name, rows in res["tables"].items():
        for row in rows:
            row.setdefault("hive", f"{t} ({path.name})")
        col.tables[f"{name}"].extend(rows)
    for st, et, desc, prov in res["events"]:
        r.add_event(st, f"{SRC}.registry", f"{t} hive", et, desc, f"{path} :: {prov}")
    for sev, title, desc in res["findings"]:
        r.add_finding(title, desc, sev, "interpretation", hive=str(path))
        for i in extract_iocs(desc, include_private=False):
            r.add_ioc(i["type"], i["value"], f"registry {t}")
    for row in res["tables"].get("run_keys", []):
        r.add_ioc("registry", row["key"] + "\\" + row["name"], f"autorun: {row['command'][:200]}")
    for row in res["tables"].get("amcache_files", []):
        if row.get("sha1") and len(row["sha1"]) == 40:
            r.add_ioc("sha1", row["sha1"].lower(), f"Amcache {row['path']}")
    info = {x["property"]: x["value"] for x in res["tables"].get("system_info", []) + res["tables"].get("os_info", [])}
    if info:
        r.add_finding(f"{t} hive system information", ", ".join(f"{k}={v}" for k, v in info.items())[:500], "info", "extracted", **info)
    if res["tables"].get("usb_storage_devices"):
        r.add_finding("USB storage device history", f"{len(res['tables']['usb_storage_devices'])} USB storage device(s) recorded", "medium", "extracted")
    return t


# ------------------------------------------------------------ file artifacts
def classify_artifact(path: Path, head: bytes) -> str | None:
    n = path.name.lower()
    if head[:8] == b"ElfFile\x00":
        return "evtx"
    if head[:4] == b"regf":
        return "hive"
    if head[4:8] == b"SCCA" or (head[:3] == b"MAM" and n.endswith(".pf")):
        return "prefetch"
    if head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == A.LNK_CLSID:
        return "lnk"
    if n.endswith(("automaticdestinations-ms", "customdestinations-ms")):
        return "jumplist"
    if n.startswith("$i") and head[:8] in (b"\x01\x00\x00\x00\x00\x00\x00\x00", b"\x02\x00\x00\x00\x00\x00\x00\x00"):
        return "recycle_i"
    if n == "info2":
        return "info2"
    if n.startswith("mplog") and n.endswith(".log"):
        return "mplog"
    sniff = head[:600].replace(b"\x00", b"")
    if b"<Task" in sniff and b"schemas.microsoft.com/windows/2004/02/mit/task" in sniff:
        return "task"
    return None


def process_artifact(path: Path, kind: str, col: _Collector, ctx=None, max_records=None):
    r = col.r
    if kind == "evtx":
        return process_evtx(path, col, max_records, ctx)
    if kind == "hive":
        return process_hive(path, col)
    with open_readonly(path) as fh:
        data = fh.read(64 << 20)
    col.counts[kind] += 1
    if kind == "prefetch":
        pf = A.parse_prefetch(data)
        times = pf.pop("last_run_times")
        col.tables["prefetch"].append({"executable": pf["executable"], "run_count": pf["run_count"], "hash": pf["prefetch_hash"],
                                       "last_run": times[0].iso() if times else None, "all_run_times": ", ".join(t.iso() for t in times),
                                       "version": f"{pf['version']} ({pf['os']})", "compressed": pf["compressed"],
                                       "files_loaded": len(pf["files_loaded"]), "file": path.name})
        for f in pf["files_loaded"]:
            col.tables["prefetch_files"].append({"prefetch": path.name, "loaded_file": f})
        for t in times:
            r.add_event(t, f"{SRC}.prefetch", "Prefetch", "program_executed", f"{pf['executable']} executed (run count {pf['run_count']})", str(path))
        for f in pf["files_loaded"]:
            if re.search(r"(?i)\\(temp|users\\public|appdata\\local\\temp|programdata)\\[^\\]+\.(exe|dll|ps1|bat)$", f):
                r.add_finding("Execution from suspicious location", f"{pf['executable']}: {f}", "medium", "interpretation", prefetch=path.name)
    elif kind == "lnk":
        l = A.parse_lnk(data)
        row = {"file": path.name, "target": l.get("target_path"), "arguments": l.get("arguments", ""), "working_dir": l.get("working_dir", ""),
               "drive_type": l.get("drive_type", ""), "volume_serial": l.get("volume_serial", ""), "volume_label": l.get("volume_label", ""),
               "machine_id": l.get("machine_id", ""), "mac_address": l.get("mac_address", ""), "target_size": l["target_size"],
               "target_created": l["target_created"].iso(), "target_modified": l["target_modified"].iso(), "target_accessed": l["target_accessed"].iso()}
        col.tables["lnk_files"].append(row)
        for k, et in (("target_created", "lnk_target_created"), ("target_modified", "lnk_target_modified"), ("target_accessed", "lnk_target_accessed")):
            if l[k].utc:
                r.add_event(l[k], f"{SRC}.lnk", "LNK", et, f"{path.name} -> {l.get('target_path')}", str(path))
        if l.get("drive_type") == "removable":
            r.add_finding("Shortcut to removable media", f"{path.name} -> {l.get('target_path')} (volume {l.get('volume_serial')})", "medium", "extracted")
        if l.get("network_share"):
            r.add_finding("Shortcut to network share", f"{path.name} -> {l['network_share']}", "low", "extracted")
    elif kind == "jumplist":
        for l in A.parse_jumplist(path):
            col.tables["jumplists"].append({"jumplist": path.name, "appid": l.get("appid"), "entry": l.get("stream"), "target": l.get("target_path"),
                                            "arguments": l.get("arguments", ""), "target_modified": l["target_modified"].iso(),
                                            "target_accessed": l["target_accessed"].iso(), "machine_id": l.get("machine_id", "")})
            if l["target_accessed"].utc:
                r.add_event(l["target_accessed"], f"{SRC}.jumplist", "JumpList", "file_opened", f"{l.get('target_path')} (appid {l.get('appid')})", str(path))
    elif kind == "recycle_i":
        i = A.parse_recycle_i(data)
        col.tables["recycle_bin"].append({"file": path.name, "original_path": i["original_path"], "size": i["original_size"],
                                          "deleted": i["deleted"].iso(), "content_file_present": (path.parent / ("$R" + path.name[2:])).exists()})
        r.add_event(i["deleted"], f"{SRC}.recyclebin", "$I", "file_deleted", f"{i['original_path']} moved to Recycle Bin", str(path))
    elif kind == "info2":
        for i in A.parse_info2(data):
            col.tables["recycle_bin"].append({"file": path.name, "original_path": i["original_path"], "size": i["original_size"],
                                              "deleted": i["deleted"].iso(), "content_file_present": None})
            r.add_event(i["deleted"], f"{SRC}.recyclebin", "INFO2", "file_deleted", f"{i['original_path']} moved to Recycler", str(path))
    elif kind == "task":
        t = A.parse_scheduled_task(data)
        for a in t["actions"] or [{"type": "", "command": "", "arguments": ""}]:
            row = {"file": str(path.name), "uri": t["uri"], "author": t["author"], "date": t["date"], "run_as": t["run_as"],
                   "run_level": t["run_level"], "hidden": t["hidden"], "triggers": ",".join(t["triggers"]), "action": a["type"],
                   "command": a["command"], "arguments": a["arguments"]}
            col.tables["scheduled_tasks"].append(row)
            full = f"{a['command']} {a['arguments']}"
            if re.search(r"(?i)(\\temp\\|\\appdata\\|\\users\\public|powershell|mshta|rundll32|regsvr32|wscript|cscript|cmd(\.exe)?\s*/c|http)", full):
                r.add_finding("Suspicious scheduled task", f"{t['uri'] or path.name}: {full}", "high", "interpretation", task=t["uri"])
                for i in extract_iocs(full):
                    r.add_ioc(i["type"], i["value"], f"scheduled task {t['uri']}")
        if t["date"]:
            from dft.core.timeutil import parse_iso
            r.add_event(parse_iso(t["date"]), f"{SRC}.tasks", "Task XML", "scheduled_task_registered", f"{t['uri']} registered by {t['author']}", str(path))
    elif kind == "mplog":
        from dft.core.timeutil import parse_iso
        rows = A.parse_mplog(data)
        for x in rows:
            x["file"] = path.name
            col.tables["defender_log"].append(x)
            st = parse_iso(x["timestamp"])
            r.add_event(st, f"{SRC}.defender", "MPLog", "defender_event", x["message"][:300], f"{path.name}:{x['line']}")
        if rows:
            r.add_finding("Windows Defender detection-related log entries", f"{len(rows)} entries in {path.name}", "medium", "extracted")
    return kind


class EvtxModule(ForensicModule):
    name = "windows.evtx"
    title = "Windows Event Logs (EVTX)"
    category = "windows"
    description = ("Parses EVTX files (or a folder of them): authentication, failed logons, account management, services, "
                   "process creation, PowerShell, RDP, Defender, Sysmon and log-clearing events, with brute-force detection.")
    input_types = ("windows_artifact", "log_file", "file", "directory")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("Evtx", package="python-evtx"),)
    options = (Option("max_records", "int", 500000, "Maximum records per file"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        col = _Collector(r)
        files = [ctx.target] if ctx.target.is_file() else sorted(ctx.target.rglob("*.evtx"))
        for i, f in enumerate(files):
            ctx.progress(i * 100 // max(len(files), 1), f.name)
            try:
                process_evtx(f, col, int(ctx.opt("max_records")), ctx)
            except Exception as exc:
                r.warnings.append(f"{f.name}: {type(exc).__name__}: {exc}")
        col.tables["event_id_statistics"] = [{"channel": k[0], "event_id": k[1], "count": v} for k, v in col.counts.most_common()
                                             if isinstance(k, tuple)]
        col.flush()
        r.summary = {"files": len(files), "records": col.counts["evtx_records"]}
        if not col.counts["evtx_records"] and r.warnings:
            r.status = "error"
        return r


class RegistryModule(ForensicModule):
    name = "windows.registry"
    title = "Windows Registry hive"
    category = "windows"
    description = ("Parses SYSTEM, SOFTWARE, NTUSER.DAT, SAM and Amcache hives: system configuration, USB history, services, ShimCache, "
                   "installed programs, autoruns, UserAssist, RecentDocs, MRUs, network profiles, accounts and Amcache entries.")
    input_types = ("windows_artifact", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("regipy"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        col = _Collector(r)
        t = process_hive(ctx.target, col)
        col.flush()
        r.summary = {"hive_type": t, "tables": {k: len(v) for k, v in col.tables.items()}}
        return r


class ArtifactModule(ForensicModule):
    name = "windows.artifact"
    title = "Windows artifact (auto-detect)"
    category = "windows"
    description = "Auto-detects and parses a single Windows artifact: Prefetch (incl. Win10 compressed), LNK, Jump List, Recycle Bin $I/INFO2, scheduled task XML, Defender MPLog, EVTX or registry hive."
    input_types = ("windows_artifact", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("olefile"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        with open_readonly(ctx.target) as fh:
            head = fh.read(4096)
        kind = classify_artifact(ctx.target, head)
        if not kind:
            r.status = "error"
            r.errors.append("not a recognised Windows artifact")
            return r
        col = _Collector(r)
        process_artifact(ctx.target, kind, col, ctx)
        col.flush()
        r.summary = {"artifact_type": kind}
        return r


TRIAGE_HINTS = ("windows/system32/winevt/logs", "windows/system32/config", "windows/prefetch", "windows/appcompat/programs",
                "windows/system32/tasks", "$recycle.bin", "recycler", "appdata/roaming/microsoft/windows/recent",
                "programdata/microsoft/windows defender/support", "ntuser.dat", "usrclass.dat")


class TriageModule(ForensicModule):
    name = "windows.triage"
    title = "Windows volume triage"
    category = "windows"
    description = ("Walks an extracted/mounted Windows volume (or a KAPE-style collection) and parses every recognised artifact: "
                   "event logs, hives, Prefetch, LNK, Jump Lists, Recycle Bin, scheduled tasks and Defender logs.")
    input_types = ("directory",)
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("regipy"), Dependency("Evtx", package="python-evtx"), Dependency("olefile"))
    options = (Option("max_records", "int", 200000, "Maximum records per EVTX file"),
               Option("max_files", "int", 500000, "Maximum files examined"))

    def run(self, ctx):
        r = self.new_result(ctx)
        col = _Collector(r)
        cands = []
        for i, p in enumerate(ctx.target.rglob("*")):
            if i > int(ctx.opt("max_files")):
                r.warnings.append("max_files reached")
                break
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(ctx.target).as_posix().lower()
            n = p.name.lower()
            if not (any(h in rel for h in TRIAGE_HINTS) or n.endswith((".evtx", ".pf", ".lnk", "destinations-ms", ".hve")) or n.startswith("$i")
                    or n in ("system", "software", "sam", "security", "ntuser.dat", "usrclass.dat", "amcache.hve", "info2")):
                continue
            try:
                with open_readonly(p) as fh:
                    head = fh.read(4096)
            except OSError:
                continue
            kind = classify_artifact(p, head)
            if kind:
                cands.append((p, kind))
        for i, (p, kind) in enumerate(cands):
            ctx.check_cancel()
            ctx.progress(i * 100 // max(len(cands), 1), f"{kind}: {p.name}")
            try:
                process_artifact(p, kind, col, ctx, int(ctx.opt("max_records")))
                col.tables["artifact_inventory"].append({"path": str(p.relative_to(ctx.target)), "type": kind, "status": "parsed"})
            except Exception as exc:
                col.tables["artifact_inventory"].append({"path": str(p.relative_to(ctx.target)), "type": kind, "status": f"error: {exc}"})
                r.warnings.append(f"{p.name} ({kind}): {type(exc).__name__}: {exc}")
        col.flush()
        r.summary = {"artifacts": len(cands), "by_type": dict(Counter(k for _, k in cands))}
        r.add_finding("Windows triage", f"{len(cands)} artifacts parsed", kind="observed", **r.summary)
        return r


MODULES = [EvtxModule, RegistryModule, ArtifactModule, TriageModule]
