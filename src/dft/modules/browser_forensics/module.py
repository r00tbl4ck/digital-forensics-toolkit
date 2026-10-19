"""Browser forensics module."""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from dft.modules.browser_forensics import browsers as B
from dft.modules.threat_intelligence.ioc import domain_is_suspicious
from dft.plugins.base import Dependency, ForensicModule, Option

SUSP_DL_EXT = (".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".msi", ".iso", ".img", ".lnk", ".jar", ".apk", ".zip", ".7z", ".rar")
FIREFOX_FILES = {"places.sqlite", "cookies.sqlite", "formhistory.sqlite", "logins.json", "extensions.json", "sessionstore.jsonlz4"}
CHROME_FILES = {"History", "Cookies", "Bookmarks", "Login Data", "Web Data", "Preferences", "Current Session", "Last Session"}


class BrowserModule(ForensicModule):
    name = "browser.analyze"
    title = "Browser forensics (Chrome/Edge/Firefox)"
    category = "browser"
    description = ("Extracts history/visits, downloads, search terms, cookies (metadata), bookmarks, saved-login metadata (never passwords), "
                   "autofill/form history, extensions and session URLs from Chromium-based browsers and Firefox. Databases are copied "
                   "before opening so originals are never modified and locked databases can be read.")
    input_types = ("browser_db", "directory", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    dependencies = (Dependency("lz4", required=False, purpose="Firefox session files"),)
    options = (Option("include_cookies_timeline", "bool", False, "Add cookie creation events to the timeline"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        target = ctx.target
        tmp = None
        try:
            if target.is_file():
                tmp = Path(tempfile.mkdtemp(prefix="dft-browser-"))
                shutil.copyfile(target, tmp / target.name)
                for suf in ("-wal", "-shm", "-journal"):
                    c = Path(str(target) + suf)
                    if c.exists():
                        shutil.copyfile(c, tmp / (target.name + suf))
                kind = "firefox" if target.name in FIREFOX_FILES else "chromium"
                profiles = [(kind, tmp)]
            else:
                profiles = B.find_profiles(target)
            tabs = {k: [] for k in ("history", "downloads", "searches", "cookies", "bookmarks", "logins", "autofill", "sessions", "extensions", "profiles")}
            for i, (kind, prof) in enumerate(profiles):
                ctx.check_cancel()
                ctx.progress(i * 100 // max(len(profiles), 1), f"{kind}: {prof.name}")
                try:
                    data = B.firefox(prof) if kind == "firefox" else B.chromium(prof)
                except Exception as exc:
                    r.warnings.append(f"{prof}: {type(exc).__name__}: {exc}")
                    continue
                label = data["browser"]
                shown = str(ctx.target / prof.relative_to(tmp)) if tmp else str(prof)
                pinfo = data.get("profile_info") or {}
                tabs["profiles"].append({"browser": label, "profile": shown, "history_entries": len(data["history"]), "downloads": len(data["downloads"]),
                                         "profile_name": pinfo.get("profile_name", ""), "accounts": ", ".join(a for a in pinfo.get("accounts", []) if a)})
                for n in data["notes"]:
                    r.warnings.append(f"{label} {shown}: {n}")
                for h in data["history"]:
                    st = h.pop("stamp")
                    tabs["history"].append({"time": st.iso(), "browser": label, **h})
                    r.add_event(st, "browser", f"{label} history", f"web_visit_{h['transition']}", f"{h['url']}" + (f" ({h['title']})" if h.get("title") else ""), shown)
                for d in data["downloads"]:
                    st, en = d.pop("start"), d.pop("end")
                    row = {"start": st.iso(), "end": en.iso() if en else None, "browser": label, **d}
                    tabs["downloads"].append(row)
                    r.add_event(st, "browser", f"{label} downloads", "file_download", f"{d['url']} -> {d['target_path']}", shown)
                    if str(d.get("target_path", "")).lower().endswith(SUSP_DL_EXT):
                        r.add_finding("Executable/archive download", f"{label}: {d['url']} -> {d['target_path']} (danger: {d.get('danger')})", "medium", "interpretation")
                    if d.get("url"):
                        r.add_ioc("url", d["url"], f"{label} download")
                for s in data["searches"]:
                    st = s.pop("stamp")
                    tabs["searches"].append({"time": st.iso(), "browser": label, **s})
                    r.add_event(st, "browser", f"{label} search", "web_search", f"searched: {s['term']}", shown)
                for c in data["cookies"]:
                    st = c.pop("created")
                    tabs["cookies"].append({"created": st.iso(), "browser": label, **c})
                    if ctx.opt("include_cookies_timeline"):
                        r.add_event(st, "browser", f"{label} cookies", "cookie_created", f"{c['host']} {c['name']}", shown)
                for b in data["bookmarks"]:
                    st = b.pop("added")
                    tabs["bookmarks"].append({"added": st.iso(), "browser": label, **b})
                    r.add_event(st, "browser", f"{label} bookmarks", "bookmark_added", f"{b['title']} {b['url']}", shown)
                for l in data["logins"]:
                    tabs["logins"].append({"browser": label, **l})
                for a in data["autofill"]:
                    tabs["autofill"].append({"browser": label, **a})
                for s in data["sessions"]:
                    tabs["sessions"].append({"browser": label, **s})
                for e in data.get("extensions", []):
                    tabs["extensions"].append({"browser": label, **e})
            for k, rows in tabs.items():
                r.add_table(k, rows)
            r.summary = {k: len(v) for k, v in tabs.items()}
            if not profiles:
                r.status = "error"
                r.errors.append("no Chromium or Firefox profile/database found")
                return r
            domains = {}
            for h in tabs["history"]:
                host = (urlparse(h["url"]).hostname or "").lower()
                if host:
                    domains[host] = domains.get(host, 0) + 1
            r.add_table("top_domains", [{"domain": d, "visits": n} for d, n in sorted(domains.items(), key=lambda x: -x[1])[:200]])
            for d in domains:
                reasons = domain_is_suspicious(d)
                if reasons:
                    r.add_finding("Visit to suspicious domain", f"{d}: {'; '.join(reasons)}", "low", "interpretation")
                    r.add_ioc("domain", d, "browser history")
            for h in tabs["history"]:
                u = h["url"].lower()
                if any(k in u for k in ("pastebin.com/raw", "transfer.sh", "anonfiles", "mega.nz", "file.io", "ngrok", "/raw.githubusercontent.com/")):
                    r.add_finding("Visit to file-sharing / paste service", h["url"], "low", "interpretation")
            if tabs["logins"]:
                r.add_finding("Saved credentials present", f"{len(tabs['logins'])} saved login record(s) (metadata only; passwords not extracted)", "info", "extracted")
            r.add_finding("Browser artefacts", ", ".join(f"{k}: {len(v)}" for k, v in tabs.items() if v), "info", "extracted")
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
        return r


MODULES = [BrowserModule]
