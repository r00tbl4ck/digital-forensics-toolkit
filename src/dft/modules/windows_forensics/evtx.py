"""Windows Event Log (EVTX) parsing and interpretation."""
from __future__ import annotations

import re
from xml.etree import ElementTree as ET

from dft.core.timeutil import parse_iso

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
               "9": "NewCredentials", "10": "RemoteInteractive (RDP)", "11": "CachedInteractive", "12": "CachedRemoteInteractive"}

# (channel hint, event id) -> (category, label, severity)
EVENT_MAP = {
    4624: ("authentication", "Successful logon", "info"), 4625: ("authentication", "Failed logon", "low"),
    4634: ("authentication", "Logoff", "info"), 4647: ("authentication", "User-initiated logoff", "info"),
    4648: ("authentication", "Logon with explicit credentials", "low"), 4672: ("privilege", "Special privileges assigned to new logon", "info"),
    4688: ("process", "Process created", "info"), 4689: ("process", "Process exited", "info"),
    4697: ("service", "Service installed (Security)", "medium"), 4698: ("scheduled_task", "Scheduled task created", "medium"),
    4699: ("scheduled_task", "Scheduled task deleted", "low"), 4702: ("scheduled_task", "Scheduled task updated", "low"),
    4720: ("account", "User account created", "medium"), 4722: ("account", "User account enabled", "low"),
    4723: ("account", "Password change attempt", "low"), 4724: ("account", "Password reset attempt", "medium"),
    4725: ("account", "User account disabled", "low"), 4726: ("account", "User account deleted", "medium"),
    4728: ("account", "Member added to global security group", "medium"), 4732: ("account", "Member added to local security group", "medium"),
    4756: ("account", "Member added to universal security group", "medium"), 4738: ("account", "User account changed", "low"),
    4740: ("account", "User account locked out", "medium"), 4767: ("account", "User account unlocked", "low"),
    4768: ("kerberos", "Kerberos TGT requested", "info"), 4769: ("kerberos", "Kerberos service ticket requested", "info"),
    4771: ("kerberos", "Kerberos pre-authentication failed", "low"), 4776: ("authentication", "NTLM credential validation", "info"),
    4778: ("rdp", "Session reconnected", "info"), 4779: ("rdp", "Session disconnected", "info"),
    1102: ("log_tampering", "Security audit log cleared", "high"), 104: ("log_tampering", "Event log cleared", "high"),
    4719: ("log_tampering", "Audit policy changed", "high"), 4616: ("system", "System time changed", "medium"),
    7045: ("service", "Service installed", "medium"), 7036: ("service", "Service state change", "info"),
    7040: ("service", "Service start type changed", "low"), 7034: ("service", "Service crashed", "low"),
    6005: ("system", "Event log service started (boot)", "info"), 6006: ("system", "Event log service stopped (shutdown)", "info"),
    6008: ("system", "Unexpected shutdown", "low"), 1074: ("system", "Shutdown/restart initiated", "info"),
    4103: ("powershell", "PowerShell module logging", "low"), 4104: ("powershell", "PowerShell script block", "low"),
    400: ("powershell", "PowerShell engine started", "info"), 800: ("powershell", "PowerShell pipeline execution", "low"),
    1116: ("defender", "Defender detected malware", "high"), 1117: ("defender", "Defender action taken", "high"),
    5001: ("defender", "Defender real-time protection disabled", "high"), 5007: ("defender", "Defender configuration changed", "medium"),
    5010: ("defender", "Defender scanning disabled", "high"), 5012: ("defender", "Defender virus scanning disabled", "high"),
    21: ("rdp", "RDP session logon (TerminalServices)", "info"), 22: ("rdp", "RDP shell start", "info"),
    24: ("rdp", "RDP session disconnected", "info"), 25: ("rdp", "RDP session reconnected", "info"),
    1149: ("rdp", "RDP user authentication succeeded", "info"),
    4657: ("registry", "Registry value modified", "low"), 4663: ("object_access", "Object access attempt", "info"),
    5140: ("share", "Network share accessed", "info"), 5145: ("share", "Network share object checked", "info"),
}
SYSMON = {1: "Process create", 3: "Network connection", 7: "Image loaded", 8: "CreateRemoteThread", 10: "Process access",
          11: "File created", 12: "Registry object added/deleted", 13: "Registry value set", 22: "DNS query", 23: "File delete", 25: "Process tampering"}
SUSPICIOUS_CMD = re.compile(r"(?i)(-enc(odedcommand)?\s|iex\s*\(|downloadstring|frombase64string|invoke-mimikatz|vssadmin\s+delete|"
                            r"wbadmin\s+delete|bcdedit\s+/set|wevtutil\s+cl|certutil\s+.*-urlcache|bitsadmin\s+/transfer|rundll32\s+.*,#?\w+|"
                            r"regsvr32\s+/s\s+/n\s+/u\s+/i:|mshta\s+http|cmd\.exe\s+/c\s+echo|net\s+user\s+\S+\s+/add|schtasks\s+/create|"
                            r"\\appdata\\local\\temp\\.*\.exe|\\users\\public\\|procdump.*lsass|comsvcs\.dll.*minidump|-w(indowstyle)?\s+hidden|"
                            r"nltest\s+/domain_trusts|whoami\s+/all|psexe(c|svc)|sekurlsa)")


def record_to_dict(xml: str) -> dict:
    root = ET.fromstring(xml)
    sysn = root.find(f"{NS}System")
    g = lambda t: sysn.find(f"{NS}{t}") if sysn is not None else None
    eid_el = g("EventID")
    prov = g("Provider")
    tc = g("TimeCreated")
    sec = g("Security")
    d = {"event_id": int(eid_el.text) if eid_el is not None and eid_el.text and eid_el.text.isdigit() else None,
         "provider": prov.get("Name") if prov is not None else "", "time": tc.get("SystemTime") if tc is not None else None,
         "record_id": (g("EventRecordID").text if g("EventRecordID") is not None else None),
         "channel": (g("Channel").text if g("Channel") is not None else ""), "computer": (g("Computer").text if g("Computer") is not None else ""),
         "level": (g("Level").text if g("Level") is not None else ""), "user_sid": sec.get("UserID") if sec is not None else "", "data": {}}
    ed = root.find(f"{NS}EventData")
    if ed is not None:
        for i, x in enumerate(ed):
            d["data"][x.get("Name") or f"param{i + 1}"] = (x.text or "").strip()
    ud = root.find(f"{NS}UserData")
    if ud is not None:
        for x in ud.iter():
            if x.text and x.text.strip() and len(list(x)) == 0:
                d["data"][x.tag.rsplit("}", 1)[-1]] = x.text.strip()
    return d


def interpret(rec: dict) -> dict:
    """Return {category, label, severity, description, flags} for a parsed record."""
    eid = rec["event_id"]
    dd = rec["data"]
    prov = rec["provider"].lower()
    if "sysmon" in prov and eid in SYSMON:
        cat, label, sev = "sysmon", f"Sysmon: {SYSMON[eid]}", "info"
    elif eid in (21, 22, 24, 25) and "terminalservices" not in prov:
        cat, label, sev = "other", f"Event {eid}", "info"
    else:
        cat, label, sev = EVENT_MAP.get(eid, ("other", f"Event {eid}", "info"))
    flags = []
    desc = label
    user = dd.get("TargetUserName") or dd.get("SubjectUserName") or dd.get("User") or ""
    dom = dd.get("TargetDomainName") or dd.get("SubjectDomainName") or ""
    if eid in (4624, 4625):
        lt = dd.get("LogonType", "")
        ip = dd.get("IpAddress", "")
        desc = f"{label}: {dom}\\{user} type {lt} ({LOGON_TYPES.get(lt, '?')}) from {ip or dd.get('WorkstationName', '-')}"
        if eid == 4625:
            desc += f" status {dd.get('Status', '')}/{dd.get('SubStatus', '')}"
        if lt == "10":
            flags.append("rdp_logon")
        if lt == "9" and dd.get("LogonProcessName", "").strip().lower() == "seclogo":
            flags.append("possible_pass_the_hash_or_runas_netonly")
            sev = "medium"
        if lt == "3" and dd.get("AuthenticationPackageName") == "NTLM" and user and not user.endswith("$") and ip not in ("-", "127.0.0.1", "::1", ""):
            flags.append("ntlm_network_logon")
    elif eid in (4688,) or ("sysmon" in prov and eid == 1):
        cmd = dd.get("CommandLine") or dd.get("ProcessCommandLine") or ""
        img = dd.get("NewProcessName") or dd.get("Image") or ""
        desc = f"{label}: {img} {cmd}".strip()
        if SUSPICIOUS_CMD.search(cmd or img):
            flags.append("suspicious_command_line")
            sev = "high"
    elif eid == 7045 or eid == 4697:
        path = dd.get("ImagePath") or dd.get("ServiceFileName") or ""
        desc = f"{label}: {dd.get('ServiceName', '')} -> {path}"
        if re.search(r"(?i)(\\temp\\|\\users\\|\\programdata\\|cmd(\.exe)?\s*/c|powershell|%comspec%|\\\\127\.0\.0\.1\\|admin\$)", path):
            flags.append("suspicious_service_path")
            sev = "high"
    elif eid == 4104:
        sb = dd.get("ScriptBlockText", "")
        desc = f"{label}: {sb[:300]}"
        if SUSPICIOUS_CMD.search(sb) or re.search(r"(?i)(amsiutils|amsiinitfailed|virtualalloc|reflection\.assembly|net\.webclient)", sb):
            flags.append("suspicious_powershell")
            sev = "high"
    elif eid in (4720, 4726, 4728, 4732, 4756, 4724, 4740):
        desc = f"{label}: {dd.get('TargetUserName', '')} (by {dd.get('SubjectUserName', '')})"
        if eid in (4728, 4732, 4756) and re.search(r"(?i)admin", dd.get("TargetUserName", "") + dd.get("GroupName", "")):
            sev = "high"
            flags.append("admin_group_change")
    elif eid in (1116, 1117):
        desc = f"{label}: {dd.get('Threat Name', '')} {dd.get('Path', '')} action={dd.get('Action Name', '')}"
    elif eid == 4698:
        desc = f"{label}: {dd.get('TaskName', '')}"
    elif "sysmon" in prov and eid == 3:
        desc = f"{label}: {dd.get('Image', '')} -> {dd.get('DestinationIp', '')}:{dd.get('DestinationPort', '')}"
    elif "sysmon" in prov and eid == 22:
        desc = f"{label}: {dd.get('Image', '')} queried {dd.get('QueryName', '')}"
    elif eid == 1149:
        desc = f"{label}: {dd.get('Param1', '')} from {dd.get('Param3', '')}"
    return {"category": cat, "label": label, "severity": sev, "description": desc, "flags": flags, "user": user}


def iter_evtx(path, max_records=None, errors=None):
    import Evtx.Evtx as evtx
    n = 0
    with evtx.Evtx(str(path)) as log:
        for rec in log.records():
            try:
                yield record_to_dict(rec.xml())
            except Exception as exc:  # corrupt record: report, continue
                if errors is not None:
                    errors.append(str(exc))
            n += 1
            if max_records and n >= max_records:
                break


def stamp(rec):
    t = rec.get("time") or ""
    st = parse_iso(t.replace(" ", "T") if t else "")
    st.tz_note = "UTC (EVTX SystemTime)"
    st.precision = "100ns" if "." in t else "s"
    return st
