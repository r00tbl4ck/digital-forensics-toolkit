"""Parsers for Windows file-based artifacts: Prefetch, LNK, Jump Lists, Recycle Bin, Scheduled Tasks, Defender logs."""
from __future__ import annotations

import re
import struct
import uuid
from pathlib import Path
from xml.etree import ElementTree as ET

from dft.core.safety import open_readonly
from dft.core.timeutil import from_filetime

# ------------------------------------------------------------------ Prefetch
PF_VERSIONS = {17: "Windows XP/2003", 23: "Windows Vista/7", 26: "Windows 8.x", 30: "Windows 10/11", 31: "Windows 11"}


def parse_prefetch(data: bytes) -> dict:
    if data[:3] == b"MAM":
        from dft.modules.windows_forensics.xpress import decompress_mam
        data = decompress_mam(data)
        compressed = True
    else:
        compressed = False
    version, sig = struct.unpack_from("<I4s", data, 0)
    if sig != b"SCCA":
        raise ValueError("not a prefetch file (SCCA signature missing)")
    exe = data[16:76].decode("utf-16le", "replace").split("\x00")[0]
    pf_hash = struct.unpack_from("<I", data, 76)[0]
    fn_off, fn_size = struct.unpack_from("<II", data, 100)
    vol_off, vol_count, vol_size = struct.unpack_from("<III", data, 108)
    if version == 17:
        times = [struct.unpack_from("<Q", data, 120)[0]]
        run_count = struct.unpack_from("<I", data, 144)[0]
    elif version == 23:
        times = [struct.unpack_from("<Q", data, 128)[0]]
        run_count = struct.unpack_from("<I", data, 152)[0]
    else:
        times = list(struct.unpack_from("<8Q", data, 128))
        run_count = struct.unpack_from("<I", data, 208 if version in (26, 30, 31) else 200)[0]
        if version >= 30 and run_count == 0:  # 30 variant 2 layout
            run_count = struct.unpack_from("<I", data, 200)[0]
    files = [f for f in data[fn_off:fn_off + fn_size].decode("utf-16le", "replace").split("\x00") if f]
    volumes = []
    for i in range(min(vol_count, 32)):
        base = vol_off + i * (104 if version >= 30 else 40 if version == 17 else 104)
        try:
            dp_off, dp_len, ctime, serial = struct.unpack_from("<IIQI", data, base)
            path = data[vol_off + dp_off:vol_off + dp_off + dp_len * 2].decode("utf-16le", "replace")
            volumes.append({"device_path": path, "serial": f"{serial:08X}", "created": from_filetime(ctime).iso()})
        except struct.error:
            break
    return {"version": version, "os": PF_VERSIONS.get(version, "unknown"), "compressed": compressed, "executable": exe,
            "prefetch_hash": f"{pf_hash:08X}", "run_count": run_count,
            "last_run_times": [from_filetime(t) for t in times if t], "files_loaded": files, "volumes": volumes}


# ------------------------------------------------------------------- LNK
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")


def parse_lnk(data: bytes) -> dict:
    if len(data) < 76 or struct.unpack_from("<I", data, 0)[0] != 0x4C or data[4:20] != LNK_CLSID:
        raise ValueError("not a Windows shortcut")
    flags, attrs, ctime, atime, wtime, size = struct.unpack_from("<IIQQQI", data, 20)
    pos = 76
    res = {"target_created": from_filetime(ctime), "target_accessed": from_filetime(atime), "target_modified": from_filetime(wtime),
           "target_size": size, "file_attributes": f"0x{attrs:08x}", "flags": f"0x{flags:08x}"}
    if flags & 0x1:  # HasLinkTargetIDList
        idl = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + idl
    if flags & 0x2:  # HasLinkInfo
        li_size, li_hdr, li_flags, vol_off, base_off, cnr_off, suffix_off = struct.unpack_from("<IIIIIII", data, pos)
        li = data[pos:pos + li_size]
        if li_flags & 1 and vol_off:
            vsize, dtype, serial, label_off = struct.unpack_from("<IIII", li, vol_off)
            res["drive_type"] = {0: "unknown", 1: "no root", 2: "removable", 3: "fixed", 4: "network", 5: "cdrom", 6: "ramdisk"}.get(dtype, dtype)
            res["volume_serial"] = f"{serial:08X}"
            res["volume_label"] = li[vol_off + label_off:].split(b"\x00")[0].decode("cp1252", "replace")
        if base_off:
            res["local_base_path"] = li[base_off:].split(b"\x00")[0].decode("cp1252", "replace")
        if li_flags & 2 and cnr_off:
            net_name_off = struct.unpack_from("<I", li, cnr_off + 8)[0]
            res["network_share"] = li[cnr_off + net_name_off:].split(b"\x00")[0].decode("cp1252", "replace")
        pos += li_size
    unicode = bool(flags & 0x80)
    for flag, key in ((0x4, "name"), (0x8, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon_location")):
        if flags & flag:
            n = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if unicode:
                res[key] = data[pos:pos + n * 2].decode("utf-16le", "replace")
                pos += n * 2
            else:
                res[key] = data[pos:pos + n].decode("cp1252", "replace")
                pos += n
    # extra data blocks
    while pos + 8 <= len(data):
        bsize, sig = struct.unpack_from("<II", data, pos)
        if bsize < 8:
            break
        if sig == 0xA0000003 and bsize >= 0x60:  # Tracker
            res["machine_id"] = data[pos + 16:pos + 32].split(b"\x00")[0].decode("ascii", "replace")
            try:
                droid = uuid.UUID(bytes_le=data[pos + 48:pos + 64])
                if droid.version == 1:
                    res["mac_address"] = ":".join(f"{b:02x}" for b in droid.node.to_bytes(6, "big"))
            except Exception:
                pass
        elif sig == 0xA0000001:  # environment variables
            res["env_target"] = data[pos + 8:pos + 268].split(b"\x00")[0].decode("cp1252", "replace")
        pos += bsize
    res["target_path"] = res.get("local_base_path") or res.get("network_share") or res.get("relative_path") or res.get("env_target", "")
    return res


def parse_jumplist(path: Path) -> list[dict]:
    """automaticDestinations-ms (OLE) or customDestinations-ms (concatenated LNKs)."""
    out = []
    with open_readonly(path) as fh:
        data = fh.read(64 << 20)
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        import olefile
        with olefile.OleFileIO(data) as ole:
            for entry in ole.listdir():
                name = entry[0]
                if name.lower() == "destlist":
                    continue
                try:
                    lnk = parse_lnk(ole.openstream(entry).read())
                    lnk["stream"] = name
                    out.append(lnk)
                except Exception:
                    continue
    else:
        for m in re.finditer(re.escape(struct.pack("<I", 0x4C) + LNK_CLSID), data):
            try:
                lnk = parse_lnk(data[m.start():m.start() + 65536])
                lnk["stream"] = f"offset {m.start()}"
                out.append(lnk)
            except Exception:
                continue
    m = re.match(r"([0-9a-f]{16})\.", path.name.lower())
    for x in out:
        x["appid"] = m.group(1) if m else ""
    return out


# ------------------------------------------------------------- Recycle Bin
def parse_recycle_i(data: bytes) -> dict:
    version, size, ftime = struct.unpack_from("<qqQ", data, 0)
    if version == 1:
        name = data[24:24 + 520].decode("utf-16le", "replace").split("\x00")[0]
    elif version == 2:
        n = struct.unpack_from("<I", data, 24)[0]
        name = data[28:28 + n * 2].decode("utf-16le", "replace").rstrip("\x00")
    else:
        raise ValueError(f"unknown $I version {version}")
    return {"version": version, "original_path": name, "original_size": size, "deleted": from_filetime(ftime)}


def parse_info2(data: bytes) -> list[dict]:
    """Windows XP Recycler INFO2."""
    out = []
    rec_size = struct.unpack_from("<I", data, 12)[0]
    pos = 20
    while pos + rec_size <= len(data):
        rec = data[pos:pos + rec_size]
        ascii_name = rec[:260].split(b"\x00")[0].decode("cp1252", "replace")
        idx, drive, ftime, size = struct.unpack_from("<IIQI", rec, 260)
        uni = rec[280:800].decode("utf-16le", "replace").split("\x00")[0] if rec_size >= 800 else ""
        out.append({"index": idx, "original_path": uni or ascii_name, "original_size": size, "deleted": from_filetime(ftime)})
        pos += rec_size
    return out


# --------------------------------------------------------- Scheduled tasks
def parse_scheduled_task(data: bytes) -> dict:
    if b"<!ENTITY" in data[:4096]:
        raise ValueError("XML entity declarations refused")
    text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8", "replace")
    text = re.sub(r"^<\?xml[^>]*\?>", "", text.strip())
    root = ET.fromstring(text)
    ns = {"t": root.tag[1:].split("}")[0]} if root.tag.startswith("{") else {}
    f = (lambda p: root.find(p, ns)) if ns else root.find
    q = (lambda p: f"t:{p}".replace("/", "/t:")) if ns else (lambda p: p)

    def txt(p):
        el = f(q(p))
        return el.text.strip() if el is not None and el.text else ""
    actions = []
    acts = f(q("Actions"))
    if acts is not None:
        for a in acts:
            tag = a.tag.rsplit("}", 1)[-1]
            cmd = a.find(q("Command"), ns) if ns else a.find("Command")
            args = a.find(q("Arguments"), ns) if ns else a.find("Arguments")
            actions.append({"type": tag, "command": cmd.text if cmd is not None else "", "arguments": args.text if args is not None else ""})
    triggers = []
    trs = f(q("Triggers"))
    if trs is not None:
        triggers = [t.tag.rsplit("}", 1)[-1] for t in trs]
    return {"uri": txt("RegistrationInfo/URI"), "author": txt("RegistrationInfo/Author"), "date": txt("RegistrationInfo/Date"),
            "description": txt("RegistrationInfo/Description"), "run_as": txt("Principals/Principal/UserId"),
            "run_level": txt("Principals/Principal/RunLevel"), "hidden": txt("Settings/Hidden"), "enabled": txt("Settings/Enabled"),
            "actions": actions, "triggers": triggers}


# ------------------------------------------------------------- Defender
MPLOG_RX = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(?P<msg>.*)$")
DEFENDER_KEYWORDS = ("DETECTION", "Threat", "threat", "Quarantine", "quarantine", "Remediation", "EMS detection", "Malware", "THREAT",
                     "Engine:Detection", "DETECTIONEVENT", "SDN:", "BM telemetry")


def parse_mplog(data: bytes) -> list[dict]:
    text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8", "replace")
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = MPLOG_RX.match(line.strip())
        if not m:
            continue
        msg = m.group("msg")
        if any(k in msg for k in DEFENDER_KEYWORDS):
            out.append({"line": i, "timestamp": m.group("ts"), "message": msg[:1000]})
    return out
