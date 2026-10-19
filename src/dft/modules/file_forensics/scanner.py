"""Filesystem-level metadata collection for logical evidence (files/directories)."""
from __future__ import annotations

import os
import stat
from pathlib import Path

from dft.core.hashing import hash_file
from dft.core.timeutil import from_unix, now_utc
from dft.modules.file_forensics.identify import file_entropy, identify_file

COMPRESSED_CATEGORIES = {"archive", "media", "image", "crypto"}
EXEC_EXT = {"exe", "dll", "scr", "com", "pif", "bat", "cmd", "vbs", "js", "jse", "ps1", "hta", "msi", "jar", "lnk", "sh", "elf", "so"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "png", "rtf", "zip"}


def owner_names(st) -> tuple[str, str]:
    try:
        import grp
        import pwd
        u = pwd.getpwuid(st.st_uid).pw_name
    except Exception:
        u = str(getattr(st, "st_uid", ""))
    try:
        import grp
        g = grp.getgrgid(st.st_gid).gr_name
    except Exception:
        g = str(getattr(st, "st_gid", ""))
    return u, g


def is_hidden(path: Path, st) -> bool:
    if any(part.startswith(".") and part not in (".", "..") for part in path.parts[-1:]):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & 0x2)  # FILE_ATTRIBUTE_HIDDEN on Windows


def file_record(path: Path, root: Path | None = None, do_hash: bool = True, do_entropy: bool = True) -> dict:
    st = path.lstat()
    info = identify_file(path) if stat.S_ISREG(st.st_mode) else {"type": "special", "category": "special"}
    user, group = owner_names(st)
    rec = {
        "path": str(path.relative_to(root)) if root else str(path),
        "name": path.name,
        "size": st.st_size,
        "type": info.get("type"),
        "subtype": info.get("subtype", ""),
        "category": info.get("category"),
        "extension": path.suffix.lower().lstrip("."),
        "extension_mismatch": bool(info.get("extension_mismatch")),
        "hidden": is_hidden(path, st),
        "mode": stat.filemode(st.st_mode),
        "mode_octal": oct(st.st_mode & 0o7777),
        "owner": user, "group": group, "uid": getattr(st, "st_uid", None), "gid": getattr(st, "st_gid", None),
        "inode": getattr(st, "st_ino", None), "links": st.st_nlink,
        "mtime": from_unix(st.st_mtime_ns / 1e9, "us").iso(),
        "atime": from_unix(st.st_atime_ns / 1e9, "us").iso(),
        "ctime": from_unix(st.st_ctime_ns / 1e9, "us").iso(),
        "btime": from_unix(st.st_birthtime, "us").iso() if hasattr(st, "st_birthtime") else None,
        "setuid": bool(st.st_mode & stat.S_ISUID), "setgid": bool(st.st_mode & stat.S_ISGID),
        "world_writable": bool(st.st_mode & stat.S_IWOTH),
        "executable_bit": bool(st.st_mode & 0o111),
    }
    if do_hash and stat.S_ISREG(st.st_mode):
        rec.update(hash_file(path, ("md5", "sha1", "sha256")))
    if do_entropy and stat.S_ISREG(st.st_mode) and st.st_size:
        rec["entropy"] = round(file_entropy(path, 16 << 20), 4)
    rec["_stat"] = st
    return rec


def suspicious_reasons(rec: dict) -> list[tuple[str, str]]:
    """Return (severity, reason) indicators. These are indicators, not proof."""
    r = []
    name = rec["name"]
    parts = name.lower().split(".")
    if "‮" in name:
        r.append(("high", "filename contains RIGHT-TO-LEFT OVERRIDE character (extension spoofing)"))
    if len(parts) >= 3 and parts[-1] in EXEC_EXT and parts[-2] in DOC_EXT:
        r.append(("high", f"double extension .{parts[-2]}.{parts[-1]}"))
    if rec.get("extension_mismatch"):
        r.append(("medium", f"extension .{rec['extension']} does not match content ({rec['type']})"))
    if rec.get("category") == "executable" and rec.get("hidden"):
        r.append(("medium", "hidden executable"))
    if rec.get("setuid") or rec.get("setgid"):
        r.append(("medium", "setuid/setgid bit set"))
    if rec.get("world_writable") and rec.get("executable_bit") and rec.get("category") in ("executable", "script"):
        r.append(("medium", "world-writable executable"))
    ent = rec.get("entropy")
    if ent and ent > 7.5 and rec.get("category") not in COMPRESSED_CATEGORIES and rec.get("subtype") not in ("docx", "xlsx", "pptx", "odf", "apk", "jar") \
            and rec.get("type") not in ("PDF document",):
        r.append(("low", f"high entropy {ent:.2f} for a {rec.get('type')} (possible encryption/packing)"))
    low_path = rec["path"].lower().replace("\\", "/")
    if rec.get("category") == "executable" and any(t in low_path for t in ("/tmp/", "/temp/", "appdata/local/temp", "/dev/shm", "/downloads/")):
        r.append(("medium", "executable in temporary/download location"))
    st = rec.get("_stat")
    if st is not None:
        now = now_utc().timestamp()
        if st.st_mtime > now + 86400:
            r.append(("low", "modification time is in the future (clock skew or timestamp manipulation)"))
        if 0 < st.st_mtime < 315532800:  # before 1980
            r.append(("low", "modification time before 1980 (possible timestamp manipulation)"))
        if st.st_mtime_ns % 1_000_000_000 == 0 and st.st_ctime_ns % 1_000_000_000 != 0 and rec.get("category") == "executable":
            r.append(("info", "mtime has zero sub-second component while ctime does not (seen with timestomping tools)"))
    return r


def walk(root: Path, follow_symlinks: bool = False, max_files: int = 1_000_000):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        dirnames.sort()
        for f in sorted(filenames):
            yield Path(dirpath) / f
            count += 1
            if count >= max_files:
                return
