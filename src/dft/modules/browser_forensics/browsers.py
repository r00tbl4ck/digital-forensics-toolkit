"""Chromium (Chrome/Edge/Brave/Opera) and Firefox artifact extraction."""
from __future__ import annotations

import json
from pathlib import Path

from dft.core.safety import open_readonly
from dft.core.timeutil import from_prtime, from_unix, from_webkit
from dft.modules.browser_forensics.sqlite_util import columns, open_copy, tables

CHROME_TRANSITIONS = {0: "link", 1: "typed", 2: "auto_bookmark", 3: "auto_subframe", 4: "manual_subframe", 5: "generated",
                      6: "auto_toplevel", 7: "form_submit", 8: "reload", 9: "keyword", 10: "keyword_generated"}
FIREFOX_VISITS = {1: "link", 2: "typed", 3: "bookmark", 4: "embed", 5: "redirect_permanent", 6: "redirect_temporary", 7: "download",
                  8: "framed_link", 9: "reload"}
DL_STATE = {0: "in_progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted"}
DANGER = {0: "not_dangerous", 1: "dangerous_file", 2: "dangerous_url", 3: "dangerous_content", 4: "maybe_dangerous", 5: "uncommon",
          6: "user_validated", 7: "dangerous_host", 8: "potentially_unwanted"}


def chromium_flavor(profile: Path) -> str:
    s = str(profile).lower()
    for k, v in (("edge", "Microsoft Edge"), ("brave", "Brave"), ("opera", "Opera"), ("vivaldi", "Vivaldi"), ("chromium", "Chromium")):
        if k in s:
            return v
    return "Google Chrome"


def chromium(profile: Path) -> dict:
    out = {"browser": chromium_flavor(profile), "profile": str(profile), "history": [], "downloads": [], "searches": [], "cookies": [],
           "bookmarks": [], "logins": [], "autofill": [], "sessions": [], "notes": []}
    h = profile / "History"
    if h.is_file():
        with open_copy(h) as con:
            if con.companions:
                out["notes"].append(f"History has uncommitted {','.join(con.companions)} data (included)")
            for r in con.execute("""SELECT v.id, u.url, u.title, v.visit_time, v.transition, v.visit_duration, u.visit_count, u.typed_count, v.from_visit
                                    FROM visits v JOIN urls u ON u.id = v.url ORDER BY v.visit_time"""):
                st = from_webkit(r["visit_time"])
                out["history"].append({"stamp": st, "url": r["url"], "title": r["title"], "transition": CHROME_TRANSITIONS.get(r["transition"] & 0xFF, r["transition"] & 0xFF),
                                       "visit_duration_s": round((r["visit_duration"] or 0) / 1e6, 1), "visit_count": r["visit_count"], "typed_count": r["typed_count"]})
            if "downloads" in tables(con):
                chain = {}
                if "downloads_url_chains" in tables(con):
                    for r in con.execute("SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"):
                        chain.setdefault(r["id"], []).append(r["url"])
                cols = columns(con, "downloads")
                for r in con.execute("SELECT * FROM downloads"):
                    out["downloads"].append({"start": from_webkit(r["start_time"]), "end": from_webkit(r["end_time"]) if "end_time" in cols else None,
                                             "target_path": r["target_path"], "url": (chain.get(r["id"]) or [r["tab_url"] if "tab_url" in cols else ""])[-1],
                                             "referrer": r["referrer"] if "referrer" in cols else "", "bytes": r["received_bytes"], "total": r["total_bytes"],
                                             "state": DL_STATE.get(r["state"], r["state"]), "danger": DANGER.get(r["danger_type"], r["danger_type"]),
                                             "mime": r["mime_type"] if "mime_type" in cols else "", "opened": bool(r["opened"]) if "opened" in cols else None})
            if "keyword_search_terms" in tables(con):
                for r in con.execute("""SELECT k.term, u.url, u.last_visit_time FROM keyword_search_terms k JOIN urls u ON u.id = k.url_id"""):
                    out["searches"].append({"stamp": from_webkit(r["last_visit_time"]), "term": r["term"], "url": r["url"]})
    for cpath in (profile / "Network" / "Cookies", profile / "Cookies"):
        if cpath.is_file():
            with open_copy(cpath) as con:
                cols = columns(con, "cookies")
                for r in con.execute("SELECT * FROM cookies"):
                    out["cookies"].append({"host": r["host_key"], "name": r["name"], "path": r["path"], "created": from_webkit(r["creation_utc"]),
                                           "expires": from_webkit(r["expires_utc"]).iso(), "last_access": from_webkit(r["last_access_utc"]).iso(),
                                           "secure": bool(r["is_secure"]), "httponly": bool(r["is_httponly"]),
                                           "value_note": "encrypted (not decrypted)" if "encrypted_value" in cols and r["encrypted_value"] else "plaintext value present"})
            break
    bm = profile / "Bookmarks"
    if bm.is_file():
        with open_readonly(bm) as fh:
            data = json.loads(fh.read(32 << 20))

        def walk(node, folder):
            if node.get("type") == "url":
                out["bookmarks"].append({"added": from_webkit(int(node.get("date_added", 0) or 0)), "title": node.get("name", ""), "url": node.get("url", ""), "folder": folder})
            for c in node.get("children", []) or []:
                walk(c, folder + "/" + node.get("name", ""))
        for k, root in (data.get("roots") or {}).items():
            if isinstance(root, dict):
                walk(root, k)
    ld = profile / "Login Data"
    if ld.is_file():
        with open_copy(ld) as con:
            cols = columns(con, "logins")
            for r in con.execute("SELECT * FROM logins"):
                out["logins"].append({"origin": r["origin_url"], "username": r["username_value"], "created": from_webkit(r["date_created"]).iso(),
                                      "last_used": from_webkit(r["date_last_used"]).iso() if "date_last_used" in cols else None,
                                      "times_used": r["times_used"] if "times_used" in cols else None,
                                      "password": "stored (encrypted; not extracted)"})
    wd = profile / "Web Data"
    if wd.is_file():
        with open_copy(wd) as con:
            if "autofill" in tables(con):
                for r in con.execute("SELECT name, value, count, date_created, date_last_used FROM autofill"):
                    out["autofill"].append({"field": r["name"], "value": str(r["value"])[:200], "count": r["count"],
                                            "first_used": from_unix(r["date_created"]).iso(), "last_used": from_unix(r["date_last_used"]).iso()})
    prefs = profile / "Preferences"
    if prefs.is_file():
        try:
            with open_readonly(prefs) as fh:
                p = json.loads(fh.read(16 << 20))
            out["profile_info"] = {"profile_name": (p.get("profile") or {}).get("name"),
                                   "accounts": [a.get("email") for a in p.get("account_info", []) if isinstance(a, dict)],
                                   "download_dir": (p.get("download") or {}).get("default_directory")}
        except (ValueError, OSError):
            pass
    import re
    sess_dir = profile / "Sessions"
    for sf in (sorted(sess_dir.glob("*")) if sess_dir.is_dir() else []) + [profile / n for n in ("Current Session", "Last Session", "Current Tabs", "Last Tabs")]:
        if sf.is_file():
            with open_readonly(sf) as fh:
                raw = fh.read(32 << 20)
            if raw[:4] == b"SNSS":
                urls = sorted(set(u.decode("latin-1") for u in re.findall(rb"https?://[\x21-\x7e]{4,1000}", raw)))
                out["sessions"] += [{"session_file": sf.name, "url": u} for u in urls]
    return out


def firefox(profile: Path) -> dict:
    out = {"browser": "Mozilla Firefox", "profile": str(profile), "history": [], "downloads": [], "searches": [], "cookies": [],
           "bookmarks": [], "logins": [], "autofill": [], "sessions": [], "notes": [], "extensions": []}
    pl = profile / "places.sqlite"
    if pl.is_file():
        with open_copy(pl) as con:
            if con.companions:
                out["notes"].append(f"places.sqlite has {','.join(con.companions)} (included)")
            for r in con.execute("""SELECT v.visit_date, v.visit_type, p.url, p.title, p.visit_count, p.typed FROM moz_historyvisits v
                                    JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date"""):
                out["history"].append({"stamp": from_prtime(r["visit_date"]), "url": r["url"], "title": r["title"],
                                       "transition": FIREFOX_VISITS.get(r["visit_type"], r["visit_type"]), "visit_count": r["visit_count"], "typed_count": r["typed"]})
            for r in con.execute("""SELECT b.title, b.dateAdded, p.url, (SELECT title FROM moz_bookmarks f WHERE f.id = b.parent) AS folder
                                    FROM moz_bookmarks b JOIN moz_places p ON p.id = b.fk WHERE b.type = 1"""):
                out["bookmarks"].append({"added": from_prtime(r["dateAdded"]), "title": r["title"], "url": r["url"], "folder": r["folder"]})
            if "moz_annos" in tables(con):
                for r in con.execute("""SELECT p.url, a.content, a.dateAdded, n.name FROM moz_annos a JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id
                                        JOIN moz_places p ON p.id = a.place_id WHERE n.name LIKE 'downloads/%'"""):
                    if r["name"] == "downloads/destinationFileURI":
                        out["downloads"].append({"start": from_prtime(r["dateAdded"]), "end": None, "target_path": r["content"], "url": r["url"],
                                                 "referrer": "", "bytes": None, "total": None, "state": "", "danger": "", "mime": "", "opened": None})
                    elif r["name"] == "downloads/metaData":
                        try:
                            md = json.loads(r["content"])
                            for d in out["downloads"]:
                                if d["url"] == r["url"]:
                                    d.update(state={0: "in_progress", 1: "complete", 3: "cancelled"}.get(md.get("state"), md.get("state")), total=md.get("fileSize"),
                                             end=from_unix(md["endTime"] / 1000, "ms") if md.get("endTime") else None)
                        except ValueError:
                            pass
    ck = profile / "cookies.sqlite"
    if ck.is_file():
        with open_copy(ck) as con:
            for r in con.execute("SELECT host, name, path, creationTime, expiry, lastAccessed, isSecure, isHttpOnly FROM moz_cookies"):
                exp = r["expiry"]
                out["cookies"].append({"host": r["host"], "name": r["name"], "path": r["path"], "created": from_prtime(r["creationTime"]),
                                       "expires": (from_unix(exp / 1000, "ms") if exp and exp > 1e11 else from_unix(exp)).iso() if exp else None,
                                       "last_access": from_prtime(r["lastAccessed"]).iso(), "secure": bool(r["isSecure"]), "httponly": bool(r["isHttpOnly"]),
                                       "value_note": "plaintext value present (not exported)"})
    fh_ = profile / "formhistory.sqlite"
    if fh_.is_file():
        with open_copy(fh_) as con:
            for r in con.execute("SELECT fieldname, value, timesUsed, firstUsed, lastUsed FROM moz_formhistory"):
                row = {"field": r["fieldname"], "value": str(r["value"])[:200], "count": r["timesUsed"], "first_used": from_prtime(r["firstUsed"]).iso(),
                       "last_used": from_prtime(r["lastUsed"]).iso()}
                out["autofill"].append(row)
                if r["fieldname"] in ("searchbar-history",):
                    out["searches"].append({"stamp": from_prtime(r["lastUsed"]), "term": r["value"], "url": ""})
    lj = profile / "logins.json"
    if lj.is_file():
        with open_readonly(lj) as fh:
            d = json.loads(fh.read(16 << 20))
        for l in d.get("logins", []):
            out["logins"].append({"origin": l.get("hostname"), "username": "(encrypted)", "created": from_unix(l.get("timeCreated", 0) / 1000, "ms").iso(),
                                  "last_used": from_unix(l.get("timeLastUsed", 0) / 1000, "ms").iso(), "times_used": l.get("timesUsed"),
                                  "password": "stored (encrypted; not extracted)"})
    ext = profile / "extensions.json"
    if ext.is_file():
        with open_readonly(ext) as fh:
            d = json.loads(fh.read(16 << 20))
        for a in d.get("addons", []):
            out["extensions"].append({"id": a.get("id"), "name": (a.get("defaultLocale") or {}).get("name"), "version": a.get("version"),
                                      "active": a.get("active"), "installed": from_unix((a.get("installDate") or 0) / 1000, "ms").iso(),
                                      "source": a.get("sourceURI")})
    for name in ("sessionstore.jsonlz4", "sessionstore-backups/recovery.jsonlz4", "sessionstore-backups/previous.jsonlz4"):
        sp = profile / name
        if sp.is_file():
            try:
                data = mozlz4(sp)
                for w in data.get("windows", []) + data.get("_closedWindows", []):
                    for tab in w.get("tabs", []):
                        ents = tab.get("entries", [])
                        if ents:
                            e = ents[-1]
                            out["sessions"].append({"session_file": name, "url": e.get("url"), "title": e.get("title"),
                                                    "last_accessed": from_unix(tab.get("lastAccessed", 0) / 1000, "ms").iso()})
            except Exception as exc:
                out["notes"].append(f"{name}: {exc}")
    return out


def mozlz4(path: Path) -> dict:
    import lz4.block
    with open_readonly(path) as fh:
        raw = fh.read(256 << 20)
    if raw[:8] != b"mozLz40\x00":
        raise ValueError("not a mozLz4 file")
    return json.loads(lz4.block.decompress(raw[8:]))


def find_profiles(root: Path) -> list[tuple[str, Path]]:
    """Locate Chromium and Firefox profiles under ``root`` (a profile, user-data dir, home or whole volume)."""
    out = []
    if root.is_file():
        return [("file", root)]
    for p in [root, *root.rglob("*")]:
        if not p.is_dir():
            continue
        if (p / "History").is_file() or (p / "Bookmarks").is_file() and (p / "Preferences").is_file():
            out.append(("chromium", p))
        elif (p / "places.sqlite").is_file():
            out.append(("firefox", p))
        if len(out) > 200:
            break
    return out
