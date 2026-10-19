"""Synthetic Chrome and Firefox profiles with known history, downloads, searches and cookies."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

WEBKIT_2024_06_10 = 13362472400000000   # 2024-06-10T05:53:20Z in WebKit microseconds
PRTIME_2024_06_10 = 1717998800000000    # 2024-06-10T05:53:20Z in PRTime


def build_chrome_profile(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(p / "History")
    con.executescript("""
    CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0,
                      last_visit_time INTEGER, hidden INTEGER DEFAULT 0);
    CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER, segment_id INTEGER,
                        visit_duration INTEGER DEFAULT 0);
    CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR, target_path LONGVARCHAR, start_time INTEGER,
                           received_bytes INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER, interrupt_reason INTEGER,
                           hash BLOB, end_time INTEGER, opened INTEGER, last_access_time INTEGER, transient INTEGER, referrer VARCHAR,
                           site_url VARCHAR, tab_url VARCHAR, tab_referrer_url VARCHAR, http_method VARCHAR, by_ext_id VARCHAR,
                           by_ext_name VARCHAR, etag VARCHAR, last_modified VARCHAR, mime_type VARCHAR, original_mime_type VARCHAR);
    CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url LONGVARCHAR);
    CREATE TABLE keyword_search_terms(keyword_id INTEGER, url_id INTEGER, term LONGVARCHAR, normalized_term LONGVARCHAR);
    """)
    t = WEBKIT_2024_06_10
    urls = [(1, "https://www.google.com/search?q=how+to+delete+event+logs", "how to delete event logs - Google Search", 1, 0, t),
            (2, "https://pastebin.com/raw/Xy12Ab34", "", 1, 1, t + 60_000_000),
            (3, "http://update-check.example.com/files/invoice.exe", "", 1, 0, t + 120_000_000),
            (4, "https://xk7q9vz2mf4lp8rt0wnb3hcy.top/panel", "Panel", 2, 1, t + 300_000_000)]
    con.executemany("INSERT INTO urls VALUES (?,?,?,?,?,?,0)", urls)
    con.executemany("INSERT INTO visits(id,url,visit_time,from_visit,transition,visit_duration) VALUES (?,?,?,?,?,?)",
                    [(1, 1, t, 0, 0x30000001, 5_000_000), (2, 2, t + 60_000_000, 0, 1, 2_000_000), (3, 3, t + 120_000_000, 0, 0, 0),
                     (4, 4, t + 300_000_000, 0, 1, 30_000_000), (5, 4, t + 900_000_000, 0, 8, 1_000_000)])
    con.execute("INSERT INTO downloads(id,guid,current_path,target_path,start_time,received_bytes,total_bytes,state,danger_type,end_time,opened,referrer,tab_url,mime_type)"
                " VALUES (1,'g1','C:\\Users\\victim\\Downloads\\invoice.exe','C:\\Users\\victim\\Downloads\\invoice.exe',?,73802,73802,1,1,?,1,'','',"
                "'application/octet-stream')", (t + 120_000_000, t + 125_000_000))
    con.execute("INSERT INTO downloads_url_chains VALUES (1,0,'http://update-check.example.com/files/invoice.exe')")
    con.execute("INSERT INTO keyword_search_terms VALUES (2,1,'how to delete event logs','how to delete event logs')")
    con.commit()
    con.close()
    con = sqlite3.connect(p / "Cookies")
    con.execute("CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, value TEXT, path TEXT, expires_utc INTEGER, is_secure INTEGER,"
                " is_httponly INTEGER, last_access_utc INTEGER, encrypted_value BLOB)")
    con.execute("INSERT INTO cookies VALUES (?,?,?,?,?,?,1,1,?,?)", (t + 300_000_000, ".xk7q9vz2mf4lp8rt0wnb3hcy.top", "session", "", "/", t + 10**13,
                                                                      t + 900_000_000, b"v10\x01\x02"))
    con.commit()
    con.close()
    con = sqlite3.connect(p / "Login Data")
    con.execute("CREATE TABLE logins(origin_url VARCHAR, username_value VARCHAR, password_value BLOB, date_created INTEGER, date_last_used INTEGER, times_used INTEGER)")
    con.execute("INSERT INTO logins VALUES ('https://mail.example.org/','victim@example.org',X'763130DEADBEEF',?,?,4)", (t - 10**12, t))
    con.commit()
    con.close()
    (p / "Bookmarks").write_text(json.dumps({"roots": {"bookmark_bar": {"name": "Bookmarks bar", "type": "folder", "children": [
        {"type": "url", "name": "Panel", "url": "https://xk7q9vz2mf4lp8rt0wnb3hcy.top/panel", "date_added": str(t + 310_000_000)}]}}}))
    (p / "Preferences").write_text(json.dumps({"profile": {"name": "Person 1"}, "account_info": [{"email": "victim@example.org"}]}))
    return p


def build_firefox_profile(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(p / "places.sqlite")
    con.executescript("""
    CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0,
                            hidden INTEGER DEFAULT 0, typed INTEGER DEFAULT 0, frecency INTEGER DEFAULT -1, last_visit_date INTEGER);
    CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
    CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL, parent INTEGER, position INTEGER, title LONGVARCHAR,
                               keyword_id INTEGER, folder_type TEXT, dateAdded INTEGER, lastModified INTEGER);
    CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
    CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0,
                           expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);
    """)
    t = PRTIME_2024_06_10
    con.executemany("INSERT INTO moz_places(id,url,title,visit_count,typed,last_visit_date) VALUES (?,?,?,?,?,?)",
                    [(1, "https://duckduckgo.com/?q=exfiltrate+files+without+detection", "search", 1, 0, t),
                     (2, "https://transfer.sh/", "transfer.sh", 1, 1, t + 60_000_000),
                     (3, "https://files-upload.example.org/falcon", "upload", 1, 0, t + 90_000_000)])
    con.executemany("INSERT INTO moz_historyvisits(id,from_visit,place_id,visit_date,visit_type) VALUES (?,?,?,?,?)",
                    [(1, 0, 1, t, 1), (2, 0, 2, t + 60_000_000, 2), (3, 0, 3, t + 90_000_000, 1)])
    con.executemany("INSERT INTO moz_bookmarks(id,type,fk,parent,title,dateAdded) VALUES (?,?,?,?,?,?)",
                    [(1, 2, None, 0, "toolbar", t), (2, 1, 2, 1, "transfer", t + 61_000_000)])
    con.execute("INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI')")
    con.execute("INSERT INTO moz_annos(place_id,anno_attribute_id,content,dateAdded) VALUES (3,1,'file:///home/alice/Downloads/falcon_budget.docx',?)", (t + 95_000_000,))
    con.commit()
    con.close()
    con = sqlite3.connect(p / "formhistory.sqlite")
    con.execute("CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT, timesUsed INTEGER, firstUsed INTEGER, lastUsed INTEGER, guid TEXT)")
    con.execute("INSERT INTO moz_formhistory VALUES (1,'searchbar-history','exfiltrate files without detection',1,?,?,'g')", (t, t))
    con.commit()
    con.close()
    con = sqlite3.connect(p / "cookies.sqlite")
    con.execute("CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, host TEXT, name TEXT, value TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER,"
                " creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER)")
    con.execute("INSERT INTO moz_cookies VALUES (1,'transfer.sh','tsid','x','/',1893456000,?,?,1,0)", (t + 60_000_000, t + 60_000_000))
    con.commit()
    con.close()
    return p
