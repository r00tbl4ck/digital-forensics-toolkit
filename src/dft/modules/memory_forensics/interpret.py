"""Rule-based interpretation of Volatility 3 output (Windows & Linux).

Each rule produces an *interpretation* (not a conclusion): it highlights
artefacts that commonly warrant review, citing the Volatility rows that
triggered it.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

from dft.modules.windows_forensics.evtx import SUSPICIOUS_CMD

EXPECTED_PARENTS = {
    "smss.exe": {"System", "smss.exe"}, "csrss.exe": {"smss.exe"}, "wininit.exe": {"smss.exe"}, "winlogon.exe": {"smss.exe"},
    "services.exe": {"wininit.exe"}, "lsass.exe": {"wininit.exe"}, "lsaiso.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe", "MsMpEng.exe"}, "taskhostw.exe": {"svchost.exe"}, "userinit.exe": {"winlogon.exe"},
    "explorer.exe": {"userinit.exe"}, "runtimebroker.exe": {"svchost.exe"},
}
SINGLETONS = {"lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe"}
LOOKALIKES = {"scvhost.exe", "svch0st.exe", "svhost.exe", "lsas.exe", "lssass.exe", "csrsss.exe", "explore.exe", "iexplorer.exe",
              "winlogin.exe", "taskhost.exe.exe", "svchosts.exe", "rundll.exe"}
SUSP_PORTS = {4444, 1337, 31337, 6666, 6667, 5555, 8081, 9001, 9050}


def _g(row: dict, *keys, default=None):
    for k in keys:
        if k in row and row[k] not in (None, ""):
            return row[k]
    return default


def windows(results: dict[str, list[dict]]) -> list[dict]:
    out = []
    ps = results.get("windows.pslist.PsList") or []
    scan = results.get("windows.psscan.PsScan") or []
    by_pid = {_g(p, "PID"): p for p in ps}
    names = Counter(str(_g(p, "ImageFileName", default="")).lower() for p in ps)
    for p in ps:
        name = str(_g(p, "ImageFileName", default=""))
        low = name.lower()
        parent = by_pid.get(_g(p, "PPID"))
        pname = str(_g(parent, "ImageFileName", default="?")) if parent else "(exited / not in list)"
        exp = EXPECTED_PARENTS.get(low)
        if exp and parent and pname.lower() not in {e.lower() for e in exp}:
            out.append({"title": f"Unexpected parent for {name}", "severity": "high",
                        "description": f"PID {_g(p, 'PID')} {name} has parent {pname} (PID {_g(p, 'PPID')}); expected {', '.join(sorted(exp))}",
                        "plugin": "windows.pslist.PsList"})
        if low in LOOKALIKES:
            out.append({"title": f"Process name resembles a system binary: {name}", "severity": "high",
                        "description": f"PID {_g(p, 'PID')}", "plugin": "windows.pslist.PsList"})
    for n in SINGLETONS:
        if names.get(n, 0) > 1:
            out.append({"title": f"Multiple {n} processes", "severity": "high",
                        "description": f"{names[n]} instances of {n}; only one is expected", "plugin": "windows.pslist.PsList"})
    if ps and scan:
        listed = {_g(p, "PID") for p in ps}
        for s in scan:
            if _g(s, "PID") not in listed and not _g(s, "ExitTime"):
                out.append({"title": f"Process found by scan but not in active list: {_g(s, 'ImageFileName')}",
                            "severity": "high", "description": f"PID {_g(s, 'PID')} has no exit time but is unlinked from the active process list "
                            "(possible DKOM hiding, or a benign race/smear in the acquisition)", "plugin": "windows.psscan.PsScan"})
    for c in results.get("windows.cmdline.CmdLine") or []:
        args = str(_g(c, "Args", default=""))
        m = SUSPICIOUS_CMD.search(args)
        if m:
            hits = [m.group(0).strip()]
            out.append({"title": f"Suspicious command line: {_g(c, 'Process')} (PID {_g(c, 'PID')})", "severity": "high",
                        "description": f"matched '{hits[0]}': {args[:400]}", "plugin": "windows.cmdline.CmdLine"})
    for m in results.get("windows.malfind.Malfind") or []:
        out.append({"title": f"Injected code candidate in {_g(m, 'Process')} (PID {_g(m, 'PID')})", "severity": "medium",
                    "description": f"{_g(m, 'Protection')} private memory at {_g(m, 'Start VPN')}; JIT engines (.NET, browsers) commonly "
                    "trigger this - review the disassembly/hexdump", "plugin": "windows.malfind.Malfind"})
    for n in results.get("windows.netscan.NetScan") or []:
        port = _g(n, "ForeignPort")
        if isinstance(port, int) and port in SUSP_PORTS:
            out.append({"title": f"Connection to commonly abused port {port}", "severity": "high",
                        "description": f"{_g(n, 'Owner')} (PID {_g(n, 'PID')}) {_g(n, 'LocalAddr')}:{_g(n, 'LocalPort')} -> "
                        f"{_g(n, 'ForeignAddr')}:{port} {_g(n, 'State')}", "plugin": "windows.netscan.NetScan"})
    for s in results.get("windows.svcscan.SvcScan") or []:
        binary = str(_g(s, "Binary", default=""))
        if re.search(r"\\(temp|appdata|users\\public|programdata)\\|powershell|cmd\.exe /c", binary, re.I):
            out.append({"title": f"Service with suspicious binary path: {_g(s, 'Name')}", "severity": "high",
                        "description": binary[:400], "plugin": "windows.svcscan.SvcScan"})
    return out


def linux(results: dict[str, list[dict]]) -> list[dict]:
    out = []
    from dft.modules.linux_forensics.parsers import SUSPICIOUS_SHELL
    for b in results.get("linux.bash.Bash") or []:
        cmd = str(_g(b, "Command", default=""))
        m = SUSPICIOUS_SHELL.search(cmd)
        if m:
            hits = [m.group(0).strip()]
            out.append({"title": f"Suspicious shell command in memory (PID {_g(b, 'PID')})", "severity": "high",
                        "description": f"matched '{hits[0]}': {cmd[:400]}", "plugin": "linux.bash.Bash"})
    for m in results.get("linux.malfind.Malfind") or []:
        out.append({"title": f"Injected code candidate in {_g(m, 'Process')} (PID {_g(m, 'PID')})", "severity": "medium",
                    "description": f"{_g(m, 'Protection')} at {_g(m, 'Start')}", "plugin": "linux.malfind.Malfind"})
    for c in results.get("linux.check_syscall.Check_syscall") or []:
        sym = str(_g(c, "Handler Symbol", "Symbol", default=""))
        if sym in ("", "UNKNOWN", "None"):
            out.append({"title": "Syscall table entry points outside known kernel symbols", "severity": "high",
                        "description": str(c)[:400], "plugin": "linux.check_syscall.Check_syscall"})
    names = defaultdict(list)
    for p in results.get("linux.pslist.PsList") or []:
        names[str(_g(p, "COMM", default=""))].append(p)
    for n in names:
        if re.match(r"^\[?k(worker|thread)", n) and any(_g(p, "PPID") not in (0, 2) for p in names[n]):
            out.append({"title": f"User-space process masquerading as kernel thread: {n}", "severity": "high",
                        "description": "kernel threads are children of kthreadd (PID 2)", "plugin": "linux.pslist.PsList"})
    for s in results.get("linux.sockstat.Sockstat") or []:
        port = _g(s, "Destination Port", "DestinationPort")
        if isinstance(port, int) and port in SUSP_PORTS:
            out.append({"title": f"Socket to commonly abused port {port}", "severity": "high",
                        "description": str({k: s[k] for k in list(s)[:10]}), "plugin": "linux.sockstat.Sockstat"})
    return out
