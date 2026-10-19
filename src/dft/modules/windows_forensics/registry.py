"""Registry hive analysis (regipy) for SYSTEM, SOFTWARE, NTUSER.DAT, UsrClass, SAM and Amcache hives."""
from __future__ import annotations

import codecs
import struct

from dft.core.timeutil import from_filetime

RUN_KEYS = [r"\Microsoft\Windows\CurrentVersion\Run", r"\Microsoft\Windows\CurrentVersion\RunOnce",
            r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"]
USERASSIST_GUIDS = {"{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}": "executables", "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}": "shortcuts"}


class Hive:
    def __init__(self, path):
        from regipy.registry import RegistryHive
        self.h = RegistryHive(str(path))
        self.path = str(path)

    def key(self, p):
        try:
            return self.h.get_key(p)
        except Exception:
            return None

    def values(self, p) -> dict:
        k = self.key(p)
        if k is None:
            return {}
        out = {}
        try:
            for v in k.get_values(as_json=False):
                out[v.name] = v.value
        except Exception:
            pass
        return out

    def subkeys(self, p):
        k = self.key(p)
        if k is None:
            return []
        try:
            return list(k.iter_subkeys())
        except Exception:
            return []

    @staticmethod
    def lastwrite(k):
        try:
            return from_filetime(k.header.last_modified)
        except Exception:
            return None

    def detect_type(self) -> str:
        t = (getattr(self.h, "hive_type", "") or "").lower()
        if t:
            return {"ntuser": "NTUSER", "system": "SYSTEM", "software": "SOFTWARE", "sam": "SAM", "security": "SECURITY",
                    "usrclass": "USRCLASS", "amcache": "AMCACHE", "bcd": "BCD"}.get(t, t.upper())
        if self.key(r"\Select") is not None:
            return "SYSTEM"
        if self.key(r"\Microsoft\Windows NT\CurrentVersion") is not None:
            return "SOFTWARE"
        if self.key(r"\Software\Microsoft") is not None:
            return "NTUSER"
        if self.key(r"\SAM\Domains") is not None:
            return "SAM"
        if self.key(r"\Root\InventoryApplicationFile") is not None or self.key(r"\Root\File") is not None:
            return "AMCACHE"
        return "UNKNOWN"


def _cs(hv: Hive) -> str:
    sel = hv.values(r"\Select")
    cur = sel.get("Current", 1)
    return f"\\ControlSet{int(cur):03d}" if isinstance(cur, int) else "\\ControlSet001"


def parse_shimcache(blob: bytes) -> list[dict]:
    out = []
    if not blob or len(blob) < 0x34:
        return out
    hdr = struct.unpack_from("<I", blob, 0)[0]
    pos = hdr if hdr in (0x30, 0x34, 0x80) else 0x34
    sig = blob[pos:pos + 4]
    if sig not in (b"10ts", b"00ts"):
        return [{"error": f"unsupported AppCompatCache format (header 0x{hdr:x}, sig {sig!r})"}]
    order = 0
    while pos + 12 <= len(blob) and blob[pos:pos + 4] in (b"10ts", b"00ts"):
        _, _, entry_len = struct.unpack_from("<4sII", blob, pos)
        body = blob[pos + 12:pos + 12 + entry_len]
        plen = struct.unpack_from("<H", body, 0)[0]
        path = body[2:2 + plen].decode("utf-16le", "replace")
        ft = struct.unpack_from("<Q", body, 2 + plen)[0]
        out.append({"order": order, "path": path, "last_modified": from_filetime(ft).iso()})
        order += 1
        pos += 12 + entry_len
    return out


def parse_userassist_value(name: str, data) -> dict:
    dec = codecs.decode(name, "rot13")
    res = {"name": dec}
    if isinstance(data, (bytes, bytearray)) and len(data) >= 68:
        res["run_count"] = struct.unpack_from("<I", data, 4)[0]
        res["focus_count"] = struct.unpack_from("<I", data, 8)[0]
        res["focus_ms"] = struct.unpack_from("<I", data, 12)[0]
        res["last_run"] = from_filetime(struct.unpack_from("<Q", data, 60)[0])
    elif isinstance(data, (bytes, bytearray)) and len(data) >= 16:
        res["run_count"] = max(0, struct.unpack_from("<I", data, 4)[0] - 5)
        res["last_run"] = from_filetime(struct.unpack_from("<Q", data, 8)[0])
    return res


def _mru_name(data) -> str:
    if isinstance(data, (bytes, bytearray)):
        try:
            return data.decode("utf-16le").split("\x00")[0]
        except UnicodeDecodeError:
            return data[:60].hex()
    return str(data)


def analyze_hive(path) -> dict:
    """Returns {hive_type, tables: {name: rows}, events: [(Stamp, event_type, description, provenance)], findings: [...]}."""
    hv = Hive(path)
    t = hv.detect_type()
    tables: dict[str, list] = {}
    events, findings = [], []

    def ev(st, et, desc, prov):
        if st is not None and st.utc is not None:
            events.append((st, et, desc, prov))

    if t == "SYSTEM":
        cs = _cs(hv)
        info = {"control_set": cs}
        info["computer_name"] = hv.values(cs + r"\Control\ComputerName\ComputerName").get("ComputerName", "")
        tz = hv.values(cs + r"\Control\TimeZoneInformation")
        info["timezone"] = tz.get("TimeZoneKeyName") or tz.get("StandardName", "")
        bias = tz.get("Bias")
        info["timezone_bias_min"] = bias - (1 << 32) if isinstance(bias, int) and bias > 0x7FFFFFFF else bias
        sd = hv.values(cs + r"\Control\Windows").get("ShutdownTime")
        if isinstance(sd, (bytes, bytearray)) and len(sd) == 8:
            st = from_filetime(struct.unpack("<Q", sd)[0])
            info["last_shutdown"] = st.iso()
            ev(st, "system_shutdown", "Last recorded shutdown (SYSTEM\\...\\Control\\Windows\\ShutdownTime)", "SYSTEM hive")
        tables["system_info"] = [{"property": k, "value": v} for k, v in info.items()]
        usb = []
        for dev in hv.subkeys(cs + r"\Enum\USBSTOR"):
            for inst in dev.iter_subkeys():
                vals = {v.name: v.value for v in inst.get_values(as_json=False)} if inst.values_count else {}
                lw = hv.lastwrite(inst)
                row = {"device": dev.name, "serial": inst.name, "friendly_name": vals.get("FriendlyName", ""),
                       "key_last_write": lw.iso() if lw else None}
                usb.append(row)
                ev(lw, "usb_device", f"USB storage {vals.get('FriendlyName', dev.name)} serial {inst.name} (key last write)", "SYSTEM\\Enum\\USBSTOR")
        tables["usb_storage_devices"] = usb
        usbids = []
        for dev in hv.subkeys(cs + r"\Enum\USB"):
            for inst in dev.iter_subkeys():
                lw = hv.lastwrite(inst)
                usbids.append({"vid_pid": dev.name, "instance": inst.name, "key_last_write": lw.iso() if lw else None})
        tables["usb_devices"] = usbids
        md = hv.values(r"\MountedDevices")
        tables["mounted_devices"] = [{"name": k, "data": (v.decode("utf-16le", "replace") if isinstance(v, bytes) and b"\x00" in v[:4] and len(v) > 24
                                                          else (v.hex() if isinstance(v, bytes) else str(v)))[:300]} for k, v in md.items()]
        svcs = []
        for s in hv.subkeys(cs + r"\Services"):
            vals = {v.name: v.value for v in s.get_values(as_json=False)} if s.values_count else {}
            ip = str(vals.get("ImagePath", ""))
            if not ip:
                continue
            lw = hv.lastwrite(s)
            row = {"service": s.name, "image_path": ip, "start": vals.get("Start"), "type": vals.get("Type"),
                   "display_name": vals.get("DisplayName", ""), "key_last_write": lw.iso() if lw else None}
            low = ip.lower()
            if any(x in low for x in ("\\temp\\", "\\users\\", "\\programdata\\", "powershell", "cmd.exe /c", "\\appdata\\")):
                row["suspicious"] = True
                findings.append(("high", "Service with suspicious ImagePath", f"{s.name}: {ip}"))
            svcs.append(row)
        tables["services"] = svcs
        shim = parse_shimcache(hv.values(cs + r"\Control\Session Manager\AppCompatCache").get("AppCompatCache", b""))
        tables["shimcache"] = shim
        ifaces = []
        for i in hv.subkeys(cs + r"\Services\Tcpip\Parameters\Interfaces"):
            vals = {v.name: v.value for v in i.get_values(as_json=False)} if i.values_count else {}
            if vals:
                ifaces.append({"interface": i.name, "dhcp_ip": vals.get("DhcpIPAddress", ""), "ip": str(vals.get("IPAddress", "")),
                               "dhcp_server": vals.get("DhcpServer", ""), "domain": vals.get("DhcpDomain", "") or vals.get("Domain", "")})
        tables["network_interfaces"] = ifaces
    elif t == "SOFTWARE":
        cv = hv.values(r"\Microsoft\Windows NT\CurrentVersion")
        info = {k: cv.get(k) for k in ("ProductName", "DisplayVersion", "CurrentBuild", "EditionID", "RegisteredOwner", "RegisteredOrganization",
                                        "InstallationType", "SystemRoot") if cv.get(k) is not None}
        if cv.get("InstallDate"):
            from dft.core.timeutil import from_unix
            st = from_unix(cv["InstallDate"])
            info["InstallDate"] = st.iso()
            ev(st, "os_installed", f"Windows installed ({info.get('ProductName', '')})", "SOFTWARE\\...\\CurrentVersion\\InstallDate")
        tables["os_info"] = [{"property": k, "value": v} for k, v in info.items()]
        progs = []
        for base in (r"\Microsoft\Windows\CurrentVersion\Uninstall", r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
            for k in hv.subkeys(base):
                vals = {v.name: v.value for v in k.get_values(as_json=False)} if k.values_count else {}
                if not vals.get("DisplayName"):
                    continue
                lw = hv.lastwrite(k)
                progs.append({"name": vals.get("DisplayName"), "version": vals.get("DisplayVersion", ""), "publisher": vals.get("Publisher", ""),
                              "install_date": vals.get("InstallDate", ""), "install_location": vals.get("InstallLocation", ""),
                              "key_last_write": lw.iso() if lw else None})
                ev(lw, "program_installed_or_updated", f"Uninstall key for {vals.get('DisplayName')} last written", base)
        tables["installed_programs"] = progs
        nets = []
        for k in hv.subkeys(r"\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"):
            vals = {v.name: v.value for v in k.get_values(as_json=False)} if k.values_count else {}
            nets.append({"profile": vals.get("ProfileName", ""), "description": vals.get("Description", ""),
                         "created": _systemtime(vals.get("DateCreated")), "last_connected": _systemtime(vals.get("DateLastConnected")),
                         "category": vals.get("Category")})
        tables["network_profiles"] = nets
        wl = hv.values(r"\Microsoft\Windows NT\CurrentVersion\Winlogon")
        for name, normal in (("Shell", "explorer.exe"), ("Userinit", "c:\\windows\\system32\\userinit.exe,")):
            v = str(wl.get(name, "")).strip().lower()
            if v and v != normal and v.rstrip(",") != normal.rstrip(","):
                findings.append(("high", f"Winlogon {name} modified", f"{name} = {wl.get(name)}"))
        ifeo = []
        for k in hv.subkeys(r"\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"):
            vals = {v.name: v.value for v in k.get_values(as_json=False)} if k.values_count else {}
            if vals.get("Debugger"):
                ifeo.append({"image": k.name, "debugger": vals["Debugger"]})
                findings.append(("high", "IFEO debugger hijack", f"{k.name} -> {vals['Debugger']}"))
        tables["ifeo_debuggers"] = ifeo
        tables["run_keys"] = _run_keys(hv, "", findings, ev)
    elif t in ("NTUSER",):
        tables["run_keys"] = _run_keys(hv, r"\Software", findings, ev)
        ua = []
        for g in hv.subkeys(r"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"):
            for v in hv.values(rf"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{g.name}\Count").items():
                row = parse_userassist_value(*v)
                row["guid_type"] = USERASSIST_GUIDS.get(g.name.upper(), g.name)
                st = row.pop("last_run", None)
                row["last_run"] = st.iso() if st else None
                ua.append(row)
                if st is not None:
                    ev(st, "program_executed", f"UserAssist: {row['name']} (run count {row.get('run_count')})", "NTUSER UserAssist")
        tables["userassist"] = ua
        rd = []
        k = hv.key(r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs")
        if k is not None:
            lw = hv.lastwrite(k)
            vals = hv.values(r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs")
            order = vals.get("MRUListEx", b"")
            for name, data in vals.items():
                if name == "MRUListEx":
                    continue
                rd.append({"mru_slot": name, "document": _mru_name(data)})
            if lw and rd:
                ev(lw, "recent_document", f"Most recent RecentDocs entry opened (key last write) - {len(rd)} entries", "NTUSER RecentDocs")
        tables["recent_docs"] = rd
        for name, path in (("typed_paths", r"\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths"),
                           ("run_mru", r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"),
                           ("typed_urls", r"\Software\Microsoft\Internet Explorer\TypedURLs"),
                           ("word_wheel_query", r"\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery")):
            vals = hv.values(path)
            tables[name] = [{"entry": k_, "value": _mru_name(v) if isinstance(v, (bytes, bytearray)) else str(v)} for k_, v in vals.items() if k_ != "MRUListEx" and k_ != "MRUList"]
        mp = []
        for k in hv.subkeys(r"\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"):
            lw = hv.lastwrite(k)
            mp.append({"mount_point": k.name, "key_last_write": lw.iso() if lw else None})
        tables["mountpoints2"] = mp
    elif t == "SAM":
        users = []
        for k in hv.subkeys(r"\SAM\Domains\Account\Users"):
            if k.name == "Names":
                continue
            vals = {v.name: v.value for v in k.get_values(as_json=False)} if k.values_count else {}
            F = vals.get("F")
            row = {"rid": int(k.name, 16) if all(c in "0123456789ABCDEFabcdef" for c in k.name) else k.name}
            if isinstance(F, (bytes, bytearray)) and len(F) >= 68:
                for off, nm in ((8, "last_logon"), (24, "password_last_set"), (32, "account_expires"), (40, "last_failed_logon")):
                    st = from_filetime(struct.unpack_from("<Q", F, off)[0])
                    row[nm] = st.iso()
                row["logon_count"] = struct.unpack_from("<H", F, 66)[0]
                row["disabled"] = bool(struct.unpack_from("<H", F, 56)[0] & 0x1)
            V = vals.get("V")
            if isinstance(V, (bytes, bytearray)) and len(V) > 0xCC:
                off, ln = struct.unpack_from("<II", V, 0x0C)
                row["username"] = V[0xCC + off:0xCC + off + ln].decode("utf-16le", "replace")
            users.append(row)
        tables["sam_users"] = users
    elif t == "AMCACHE":
        rows = []
        for k in hv.subkeys(r"\Root\InventoryApplicationFile"):
            vals = {v.name: v.value for v in k.get_values(as_json=False)} if k.values_count else {}
            fid = str(vals.get("FileId", ""))
            lw = hv.lastwrite(k)
            rows.append({"path": vals.get("LowerCaseLongPath", ""), "sha1": fid[4:] if fid.startswith("0000") else fid,
                         "product": vals.get("ProductName", ""), "publisher": vals.get("Publisher", ""), "version": vals.get("Version", ""),
                         "link_date": vals.get("LinkDate", ""), "size": vals.get("Size", ""), "key_last_write": lw.iso() if lw else None})
            ev(lw, "program_present", f"Amcache entry {vals.get('LowerCaseLongPath', k.name)}", "Amcache InventoryApplicationFile")
        tables["amcache_files"] = rows
    return {"hive_type": t, "tables": tables, "events": events, "findings": findings}


def _systemtime(b) -> str | None:
    if isinstance(b, (bytes, bytearray)) and len(b) == 16:
        y, mo, _, d, h, mi, s, ms = struct.unpack("<8H", b)
        try:
            return f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{s:02d} (local time)"
        except Exception:
            return None
    return None


def _run_keys(hv, prefix, findings, ev):
    rows = []
    for rk in RUN_KEYS:
        k = hv.key(prefix + rk)
        if k is None:
            continue
        lw = hv.lastwrite(k)
        for name, val in hv.values(prefix + rk).items():
            row = {"key": prefix + rk, "name": name, "command": str(val), "key_last_write": lw.iso() if lw else None}
            low = str(val).lower()
            if any(x in low for x in ("\\temp\\", "\\users\\public", "powershell", "mshta", "wscript", "cscript", "regsvr32", " -enc",
                                      "http://", "https://", "\\programdata\\")) or ("rundll32" in low and "javascript" in low):
                row["suspicious"] = True
                findings.append(("high", "Suspicious autorun entry", f"{prefix + rk}\\{name} = {val}"))
            elif "\\appdata\\" in low and "\\microsoft\\" not in low:
                row["suspicious"] = True
                findings.append(("medium", "Autorun from user profile", f"{prefix + rk}\\{name} = {val}"))
            rows.append(row)
        if lw and rows:
            ev(lw, "autorun_key_modified", f"Run key {prefix + rk} last written", "registry")
    return rows
