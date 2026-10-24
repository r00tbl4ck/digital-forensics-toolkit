"""Behaviour model shared by the emulator and the VM sandbox.

Both engines produce a list of *normalised events*::

    {"seq": int, "time": str|None, "pid": int|None, "tid": int|None, "pc": str|None,
     "category": "api|file|registry|network|process|memory|module|exception|other",
     "event": str,            # engine-specific event name, e.g. file_write, reg_write_value, net_http
     "api": str|None,         # module.function for API events
     "target": str,           # path / key / host / command line / address
     "value": str,            # value name, port, size ...
     "details": dict}

``assess`` turns those events into findings. Findings are interpretations of
observed behaviour in the analysis environment, not proof of what the sample
does on a real victim machine.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

PERSIST_KEYS = re.compile(r"\\(Run|RunOnce|RunServices|RunOnceEx)(\\|$)|\\Winlogon(\\|$)|\\CurrentControlSet\\Services\\|"
                          r"\\Image File Execution Options\\|\\Explorer\\Shell Folders|\\AppInit_DLLs|\\Policies\\Explorer\\Run",
                          re.I)
SUSPICIOUS_CMD = re.compile(r"vssadmin(\.exe)?\s+delete|wbadmin\s+delete|bcdedit.*(recoveryenabled|bootstatuspolicy)|"
                            r"wmic\s+shadowcopy\s+delete|powershell.*(-enc|-e\s|downloadstring|iex|frombase64string|hidden)|"
                            r"schtasks\s+/create|icacls\s+.*grant\s+everyone|attrib\s+\+h|reg\s+add\s+.*\\run|"
                            r"net\s+(user|localgroup)\s+.*\s/add|certutil.*-urlcache|mshta\s+http|rundll32\s+.*,|"
                            r"cmd(\.exe)?\s+/c\s+.*(del|taskkill)", re.I)
INJECTION_APIS = {"virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex", "ntcreatethreadex",
                  "queueuserapc", "ntqueueapcthread", "setthreadcontext", "ntwritevirtualmemory", "rtlcreateuserthread",
                  "ntmapviewofsection", "zwmapviewofsection"}
CRYPTO_APIS = {"cryptencrypt", "cryptgenkey", "cryptimportkey", "cryptacquirecontexta", "cryptacquirecontextw",
               "bcryptencrypt", "bcryptgeneratesymmetrickey", "cryptderivekey", "cryptgenrandom"}
ENUM_APIS = {"findfirstfilea", "findfirstfilew", "findnextfilea", "findnextfilew", "findfirstfileexw", "findfirstfileexa"}
ANTI_ANALYSIS = {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess", "outputdebugstringa",
                 "getticketcount", "gettickcount", "gettickcount64", "queryperformancecounter", "ntdelayexecution"}
KEYLOG_APIS = {"setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate", "registerrawinputdevices"}
PRIV_APIS = {"adjusttokenprivileges", "lookupprivilegevaluea", "lookupprivilegevaluew", "openprocesstoken"}
SERVICE_APIS = {"createservicea", "createservicew", "startservicea", "startservicew", "changeserviceconfiga", "changeserviceconfigw"}
DISCOVERY_APIS = {"getcomputernamea", "getcomputernamew", "getusernamea", "getusernamew", "getadaptersinfo", "getadaptersaddresses",
                  "netshareenum", "netserverenum", "wnetopenenuma", "wnetopenenumw", "getlogicaldrives", "getlogicaldrivestringsw",
                  "getlogicaldrivestringsa", "getdrivetypew", "getdrivetypea", "getsysteminfo", "getversionexa", "getversionexw"}
EXEC_EXT = re.compile(r"\.(exe|dll|sys|scr|com|bat|cmd|ps1|vbs|js|hta|lnk)$", re.I)


def _fn(api: str | None) -> str:
    return (api or "").split(".")[-1].split("!")[-1].lower()


def assess(events: list[dict], sample_pid: int | None = None) -> list[dict]:
    """Behaviour rules -> list of {title, description, severity, kind, evidence}."""
    out: list[dict] = []

    def add(title, desc, sev, evidence=None, kind="interpretation"):
        out.append({"title": title, "description": desc, "severity": sev, "kind": kind, "evidence": (evidence or [])[:50]})

    apis = Counter(_fn(e.get("api")) for e in events if e["category"] == "api")
    by_cat = defaultdict(list)
    for e in events:
        by_cat[e["category"]].append(e)

    # persistence
    persist = [e for e in by_cat["registry"] if e["event"] in ("reg_write_value", "reg_create_key", "RegistryValueSet", "set_value")
               and PERSIST_KEYS.search(e["target"] or "")]
    if persist:
        add("Persistence via registry", "Wrote autostart registry locations: " +
            "; ".join(sorted({e['target'] + (f" -> value '{e['value']}'" if e.get('value') else "") for e in persist}))[:800], "high", persist)
    created = [e for e in by_cat["registry"] if e["event"] in ("service_created", "task_created")]
    for e in created:
        what = "Service" if e["event"] == "service_created" else "Scheduled task"
        add(f"{what} created", f"{e['target']}: {e['details'].get('image') or e['details'].get('action') or ''}", "high", [e])
    if apis.keys() & SERVICE_APIS:
        add("Service creation or modification", "Called " + ", ".join(sorted(apis.keys() & SERVICE_APIS)), "high",
            [e for e in by_cat["api"] if _fn(e["api"]) in SERVICE_APIS])

    # process creation
    procs = by_cat["process"]
    if procs:
        sus = [e for e in procs if SUSPICIOUS_CMD.search(e["target"] or "")]
        if sus:
            add("Suspicious command execution", "; ".join(sorted({e["target"] for e in sus}))[:800], "high", sus)
        add("Child process creation", f"{len(procs)} process(es) started: " +
            "; ".join(sorted({e['target'] for e in procs}))[:800], "medium", procs)

    # injection
    inj = [e for e in by_cat["memory"] if e["event"] in ("thread_inject", "ProcessInjection", "CreateRemoteThread")]
    foreign_writes = [e for e in by_cat["memory"] if e["event"] == "mem_write" and e["details"].get("target_pid")
                      and sample_pid and e["details"]["target_pid"] != sample_pid]
    inj_api = apis.keys() & INJECTION_APIS
    if inj or foreign_writes or len(inj_api) >= 2:
        add("Process injection behaviour", "Wrote to / started threads in another process" +
            (f"; APIs: {', '.join(sorted(inj_api))}" if inj_api else ""), "critical" if inj or foreign_writes else "high",
            inj + foreign_writes + [e for e in by_cat["api"] if _fn(e["api"]) in INJECTION_APIS])

    # self-modifying / unpacking
    rwx = [e for e in by_cat["memory"] if e["event"] in ("mem_alloc", "mem_protect") and "x" in str(e.get("value", "")).lower()
           and "w" in str(e.get("value", "")).lower()]
    dyn = [e for e in events if e["event"] == "dynamic_code"]
    if dyn or len(rwx) >= 1:
        add("Executable memory written at run time", f"{len(rwx)} writable+executable allocation(s), {len(dyn)} execution(s) of "
            "dynamically written code: typical of unpacking or shellcode loaders", "medium", dyn + rwx)

    # network
    net = by_cat["network"]
    if net:
        hosts = sorted({e["target"] for e in net if e["target"]})
        add("Network activity", f"{len(net)} network event(s); destinations: " + ", ".join(hosts)[:800], "medium", net)

    # files
    writes = [e for e in by_cat["file"] if e["event"] in ("file_write", "file_create", "FileCreate", "file_created")]
    dropped_exec = [e for e in writes if EXEC_EXT.search(e["target"] or "")]
    if dropped_exec:
        add("Writes executable files", "; ".join(sorted({e['target'] for e in dropped_exec}))[:800], "high", dropped_exec)
    deletes = [e for e in by_cat["file"] if e["event"] in ("file_delete", "FileDelete")]
    renames = [e for e in by_cat["api"] if _fn(e["api"]) in ("movefilea", "movefilew", "movefileexa", "movefileexw")]
    crypt = apis.keys() & CRYPTO_APIS
    enum = apis.keys() & ENUM_APIS
    if crypt and (enum or len(writes) > 20 or len(renames) > 10):
        add("Ransomware-like behaviour", f"Encryption APIs ({', '.join(sorted(crypt))}) combined with file enumeration "
            f"({', '.join(sorted(enum)) or 'none'}), {len(writes)} file write(s) and {len(renames)} rename(s)", "high",
            [e for e in by_cat["api"] if _fn(e["api"]) in crypt | enum][:50])
    elif crypt:
        add("Uses cryptographic APIs", ", ".join(sorted(crypt)), "low", [e for e in by_cat["api"] if _fn(e["api"]) in crypt])
    if len(writes) + len(deletes) > 50:
        add("Mass file modification", f"{len(writes)} file write(s) and {len(deletes)} deletion(s)", "high", (writes + deletes)[:50])

    # misc capabilities
    for apiset, title, sev, desc in ((KEYLOG_APIS, "Keyboard capture APIs", "high", "keylogging capability"),
                                     (PRIV_APIS, "Privilege adjustment", "medium", "token privilege manipulation"),
                                     (ANTI_ANALYSIS, "Anti-analysis / timing checks", "low", "debugger or timing checks often used to evade analysis"),
                                     (DISCOVERY_APIS, "System and network discovery", "low", "host / network reconnaissance")):
        hit = apis.keys() & apiset
        if hit:
            add(title, f"{desc}: {', '.join(sorted(hit))}", sev, [e for e in by_cat["api"] if _fn(e["api"]) in apiset][:30])

    # extracted facts
    mutexes = [e for e in by_cat["api"] if _fn(e["api"]) in ("createmutexa", "createmutexw", "openmutexa", "openmutexw")]
    names = sorted({str(e["details"].get("name") or e["target"]) for e in mutexes if e["details"].get("name") or e["target"]})
    if names:
        add("Mutex names", ", ".join(names)[:500], "info", mutexes, kind="extracted")
    return out


def iocs(events: list[dict]) -> list[dict]:
    """Indicators observed at run time (hosts, URLs, files, registry, mutexes, commands)."""
    from dft.modules.threat_intelligence.ioc import extract_iocs
    out, seen = [], set()

    def add(t, v, ctx):
        if v and (t, v) not in seen:
            seen.add((t, v))
            out.append({"type": t, "value": v, "context": ctx})
    for e in events:
        c, tgt = e["category"], e.get("target") or ""
        if c == "network":
            for i in extract_iocs(tgt + " " + str(e["details"].get("url", ""))):
                if i["type"] in ("url", "domain", "ipv4", "ipv6", "email"):
                    add(i["type"], i["value"], f"{e['event']} at run time")
            if tgt and not extract_iocs(tgt):
                add("domain" if "." in tgt and not tgt.replace(".", "").isdigit() else "ipv4", tgt, f"{e['event']} at run time")
        elif c == "file" and e["event"] in ("file_write", "file_create", "FileCreate", "file_created"):
            add("file_path", tgt, "file written at run time")
        elif c == "registry" and e["event"] in ("reg_write_value", "reg_create_key", "RegistryValueSet", "set_value"):
            add("registry_key", tgt, "registry modified at run time")
        elif c == "process":
            add("command_line", tgt, "process started at run time")
    for e in events:
        if e["category"] == "api" and _fn(e["api"]).startswith(("createmutex", "openmutex")) and e["details"].get("name"):
            add("mutex", e["details"]["name"], "mutex at run time")
    return out
