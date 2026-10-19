"""Mobile artifact parsers for legally acquired, accessible data.

Supported: Android ADB backups (.ab, unencrypted), Android logical
extractions (app databases), iOS iTunes/Finder backups (unencrypted).
Encryption, screen locks and access controls are NEVER bypassed: encrypted
backups are reported and skipped.
"""
from __future__ import annotations

import io
import plistlib
import tarfile
import zlib
from pathlib import Path

from dft.core.safety import LimitedReader, open_readonly
from dft.core.timeutil import from_cocoa, from_unix, from_unix_ms
from dft.modules.browser_forensics.sqlite_util import columns, open_copy, tables

SMS_TYPES = {1: "received", 2: "sent", 3: "draft", 4: "outbox", 5: "failed", 6: "queued"}
CALL_TYPES = {1: "incoming", 2: "outgoing", 3: "missed", 4: "voicemail", 5: "rejected", 6: "blocked", 7: "answered_externally"}


def read_ab_header(path: Path) -> dict:
    with open_readonly(path) as fh:
        head = fh.read(1024)
    lines = head.split(b"\n", 4)
    if lines[0] != b"ANDROID BACKUP":
        raise ValueError("not an Android backup")
    return {"version": int(lines[1]), "compressed": lines[2] == b"1", "encryption": lines[3].decode(errors="replace"),
            "payload_offset": sum(len(x) + 1 for x in lines[:4])}


def ab_tar(path: Path, max_bytes: int = 8 << 30) -> tarfile.TarFile:
    h = read_ab_header(path)
    if h["encryption"] != "none":
        raise PermissionError(f"backup is encrypted ({h['encryption']}); DFT does not bypass encryption - supply a decrypted backup")
    fh = open_readonly(path)
    fh.seek(h["payload_offset"])
    if h["compressed"]:
        d = zlib.decompressobj()
        buf = bytearray()
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            buf += d.decompress(chunk)
            if len(buf) > max_bytes:
                raise ValueError("decompressed backup exceeds size limit")
        buf += d.flush()
        stream = io.BytesIO(bytes(buf))
    else:
        stream = io.BufferedReader(LimitedReader(fh, max_bytes))
    return tarfile.open(fileobj=stream, mode="r|*" if not h["compressed"] else "r:")


def android_sms(db: Path) -> list[dict]:
    out = []
    with open_copy(db) as con:
        if "sms" not in tables(con):
            return out
        cols = columns(con, "sms")
        for r in con.execute("SELECT * FROM sms ORDER BY date"):
            out.append({"stamp": from_unix_ms(r["date"]), "address": r["address"], "direction": SMS_TYPES.get(r["type"], r["type"]),
                        "body": r["body"], "read": r["read"] if "read" in cols else None,
                        "date_sent": from_unix_ms(r["date_sent"]).iso() if "date_sent" in cols and r["date_sent"] else None})
    return out


def android_calls(db: Path) -> list[dict]:
    out = []
    with open_copy(db) as con:
        if "calls" not in tables(con):
            return out
        cols = columns(con, "calls")
        for r in con.execute("SELECT * FROM calls ORDER BY date"):
            out.append({"stamp": from_unix_ms(r["date"]), "number": r["number"], "direction": CALL_TYPES.get(r["type"], r["type"]),
                        "duration_s": r["duration"], "name": r["name"] if "name" in cols else ""})
    return out


def android_contacts(db: Path) -> list[dict]:
    out = []
    with open_copy(db) as con:
        t = tables(con)
        if {"raw_contacts", "data", "mimetypes"} <= set(t):
            q = """SELECT rc._id, rc.display_name, m.mimetype, d.data1 FROM raw_contacts rc JOIN data d ON d.raw_contact_id = rc._id
                   JOIN mimetypes m ON m._id = d.mimetype_id"""
            people = {}
            for r in con.execute(q):
                p = people.setdefault(r["_id"], {"name": r["display_name"], "phones": [], "emails": []})
                if r["mimetype"].endswith("phone_v2"):
                    p["phones"].append(r["data1"])
                elif r["mimetype"].endswith("email_v2"):
                    p["emails"].append(r["data1"])
            out = [{"name": p["name"], "phones": ", ".join(p["phones"]), "emails": ", ".join(p["emails"])} for p in people.values()]
    return out


def ios_backup_info(root: Path) -> dict:
    info = {}
    for name in ("Info.plist", "Manifest.plist", "Status.plist"):
        p = root / name
        if p.is_file():
            with open_readonly(p) as fh:
                try:
                    d = plistlib.loads(fh.read(16 << 20))
                except Exception:
                    continue
            if name == "Manifest.plist":
                info["encrypted"] = bool(d.get("IsEncrypted"))
                lk = d.get("Lockdown") or {}
                info.update({k: lk.get(k) for k in ("DeviceName", "ProductVersion", "ProductType", "BuildVersion") if lk.get(k)})
            elif name == "Info.plist":
                for k in ("Device Name", "Display Name", "Product Type", "Product Version", "Serial Number", "IMEI", "Phone Number",
                          "Last Backup Date", "Target Identifier", "Build Version"):
                    if d.get(k) is not None:
                        v = d[k]
                        info[k] = v.isoformat() if hasattr(v, "isoformat") else v
                info["installed_apps"] = list(d.get("Installed Applications", []))[:2000]
    return info


def ios_files(root: Path) -> dict[str, Path]:
    """Map 'Domain-relativePath' -> physical file in the backup, from Manifest.db."""
    mdb = root / "Manifest.db"
    out = {}
    if not mdb.is_file():
        return out
    with open_copy(mdb) as con:
        for r in con.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags = 1 OR flags IS NULL"):
            p = root / r["fileID"][:2] / r["fileID"]
            if p.is_file():
                out[f"{r['domain']}-{r['relativePath']}"] = p
    return out


def ios_sms(db: Path) -> list[dict]:
    out = []
    with open_copy(db) as con:
        if "message" not in tables(con):
            return out
        cols = columns(con, "message")
        svc = "m.service" if "service" in cols else "''"
        for r in con.execute(f"""SELECT m.ROWID, m.text, m.date, m.is_from_me, {svc} AS service, h.id AS handle FROM message m
                                 LEFT JOIN handle h ON h.ROWID = m.handle_id ORDER BY m.date"""):
            out.append({"stamp": from_cocoa(r["date"]), "address": r["handle"], "direction": "sent" if r["is_from_me"] else "received",
                        "body": r["text"], "service": r["service"]})
    return out


def ios_calls(db: Path) -> list[dict]:
    out = []
    with open_copy(db) as con:
        if "ZCALLRECORD" not in tables(con):
            return out
        for r in con.execute("SELECT ZADDRESS, ZDATE, ZDURATION, ZORIGINATED, ZANSWERED FROM ZCALLRECORD ORDER BY ZDATE"):
            addr = r["ZADDRESS"]
            if isinstance(addr, bytes):
                addr = addr.decode("utf-8", "replace")
            out.append({"stamp": from_cocoa(r["ZDATE"]), "number": addr, "direction": "outgoing" if r["ZORIGINATED"] else ("incoming" if r["ZANSWERED"] else "missed"),
                        "duration_s": round(r["ZDURATION"] or 0, 1), "name": ""})
    return out


def ios_contacts(db: Path) -> list[dict]:
    out = []
    with open_copy(db) as con:
        if "ABPerson" not in tables(con):
            return out
        mv = {}
        if "ABMultiValue" in tables(con):
            for r in con.execute("SELECT record_id, property, value FROM ABMultiValue"):
                mv.setdefault(r["record_id"], {}).setdefault("phones" if r["property"] == 3 else "emails" if r["property"] == 4 else "other", []).append(str(r["value"]))
        for r in con.execute("SELECT ROWID, First, Last, Organization FROM ABPerson"):
            m = mv.get(r["ROWID"], {})
            out.append({"name": " ".join(x for x in (r["First"], r["Last"]) if x) or r["Organization"] or "", "phones": ", ".join(m.get("phones", [])),
                        "emails": ", ".join(m.get("emails", []))})
    return out


def sqlite_overview(db: Path, max_tables: int = 200) -> list[dict]:
    out = []
    with open_copy(db) as con:
        for t in tables(con)[:max_tables]:
            try:
                n = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            except Exception:
                n = None
            cols = columns(con, t)
            ts_cols = [c for c in cols if any(k in c.lower() for k in ("date", "time", "timestamp", "created", "modified"))]
            out.append({"database": db.name, "table": t, "rows": n, "columns": len(cols), "timestamp_columns": ", ".join(ts_cols)})
    return out


def parse_logcat(text: str) -> list[dict]:
    import re
    rx = re.compile(r"^(\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2}\.\d{3})\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]+):\s(.*)$")
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = rx.match(line)
        if m:
            out.append({"line": i, "date": m.group(1), "time": m.group(2), "pid": m.group(3), "level": m.group(5), "tag": m.group(6).strip(),
                        "message": m.group(7)[:500]})
    return out
