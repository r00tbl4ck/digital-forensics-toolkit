"""Synthetic Android and iOS logical data (fabricated, documentation phone numbers)."""
from __future__ import annotations

import hashlib
import io
import plistlib
import sqlite3
import tarfile
import zlib
from pathlib import Path

T_MS = 1718000000000  # 2024-06-10T06:13:20Z


def _android_dbs(base: Path):
    base.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(base / "mmssms.db")
    con.execute("CREATE TABLE sms(_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, date_sent INTEGER, read INTEGER, type INTEGER, body TEXT)")
    con.executemany("INSERT INTO sms(address,date,date_sent,read,type,body) VALUES (?,?,?,?,?,?)",
                    [("+15555550100", T_MS, T_MS - 2000, 1, 1, "package ready. pickup code 4471"),
                     ("+15555550100", T_MS + 60000, 0, 1, 2, "ok. send the link"),
                     ("+15555550100", T_MS + 120000, T_MS + 119000, 0, 1, "http://update-check.example.com/files/invoice.exe")])
    con.commit()
    con.close()
    con = sqlite3.connect(base / "calllog.db")
    con.execute("CREATE TABLE calls(_id INTEGER PRIMARY KEY, number TEXT, date INTEGER, duration INTEGER, type INTEGER, name TEXT)")
    con.executemany("INSERT INTO calls(number,date,duration,type,name) VALUES (?,?,?,?,?)",
                    [("+15555550100", T_MS - 3600000, 182, 2, "J"), ("+15555550199", T_MS + 7200000, 0, 3, "")])
    con.commit()
    con.close()
    con = sqlite3.connect(base / "contacts2.db")
    con.executescript("""CREATE TABLE raw_contacts(_id INTEGER PRIMARY KEY, display_name TEXT);
    CREATE TABLE mimetypes(_id INTEGER PRIMARY KEY, mimetype TEXT);
    CREATE TABLE data(_id INTEGER PRIMARY KEY, raw_contact_id INTEGER, mimetype_id INTEGER, data1 TEXT);
    INSERT INTO raw_contacts VALUES (1,'J');
    INSERT INTO mimetypes VALUES (1,'vnd.android.cursor.item/phone_v2'),(2,'vnd.android.cursor.item/email_v2');
    INSERT INTO data VALUES (1,1,1,'+15555550100'),(2,1,2,'j@example.net');""")
    con.commit()
    con.close()


def build_android_dir(root: Path) -> Path:
    _android_dbs(root / "data/data/com.android.providers.telephony/databases")
    (root / "data/system").mkdir(parents=True, exist_ok=True)
    (root / "data/system/packages.list").write_text("com.whatsapp 10123 0 /data/user/0/com.whatsapp default\ncom.example.vpn 10200 0 /data/user/0/com.example.vpn default\n")
    (root / "logcat.txt").write_text("06-10 06:13:20.123  1234  1250 I ActivityManager: Start proc com.example.vpn\n")
    return root


def build_android_ab(path: Path) -> Path:
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    _android_dbs(tmp / "apps/com.android.providers.telephony/db")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for p in sorted((tmp / "apps").rglob("*")):
            tf.add(p, arcname=str(p.relative_to(tmp)), recursive=False)
    path.write_bytes(b"ANDROID BACKUP\n5\n1\nnone\n" + zlib.compress(buf.getvalue()))
    return path


def build_ios_backup(root: Path, encrypted: bool = False) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "Test iPhone", "Product Type": "iPhone14,2", "Product Version": "17.5",
                                                      "Serial Number": "SYNTH0000001", "Installed Applications": ["com.apple.mobilesafari", "org.whispersystems.signal"]}))
    (root / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": encrypted, "Lockdown": {"DeviceName": "Test iPhone", "ProductVersion": "17.5"}}))
    sms_rel = ("HomeDomain", "Library/SMS/sms.db")
    fid = hashlib.sha1(f"{sms_rel[0]}-{sms_rel[1]}".encode()).hexdigest()
    (root / fid[:2]).mkdir(exist_ok=True)
    con = sqlite3.connect(root / fid[:2] / fid)
    con.executescript("""CREATE TABLE handle(ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
    CREATE TABLE message(ROWID INTEGER PRIMARY KEY, text TEXT, handle_id INTEGER, date INTEGER, is_from_me INTEGER, service TEXT);
    INSERT INTO handle VALUES (1,'+15555550123','iMessage');""")
    cocoa_ns = (1718000000 - 978307200) * 1_000_000_000
    con.executemany("INSERT INTO message(text,handle_id,date,is_from_me,service) VALUES (?,?,?,?,?)",
                    [("meet at the usual place", 1, cocoa_ns, 0, "iMessage"), ("bring the drive", 1, cocoa_ns + 30_000_000_000, 1, "iMessage")])
    con.commit()
    con.close()
    con = sqlite3.connect(root / "Manifest.db")
    con.execute("CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)")
    con.execute("INSERT INTO Files VALUES (?,?,?,1,NULL)", (fid, *sms_rel))
    con.commit()
    con.close()
    return root
