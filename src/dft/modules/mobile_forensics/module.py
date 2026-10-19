"""Mobile forensics module (Android & iOS logical data)."""
from __future__ import annotations

import tempfile
from pathlib import Path

from dft.core.safety import safe_extract_tar
from dft.modules.browser_forensics.sqlite_util import is_sqlite
from dft.modules.mobile_forensics import parsers as M
from dft.plugins.base import ForensicModule, Option

UNSUPPORTED = ("Physical/full-file-system extraction, chip-off, JTAG/ISP, bootloader exploits, lock-screen or encryption bypass, "
               "encrypted iOS/Android backups without the password, and cloud acquisition are NOT supported by design. "
               "Use legally authorised acquisition tools and supply decrypted, logically acquired data.")


class MobileModule(ForensicModule):
    name = "mobile.analyze"
    title = "Mobile forensics (Android / iOS)"
    category = "mobile"
    description = ("Parses legally acquired logical mobile data: Android ADB backups (.ab), Android app databases (SMS, contacts, call log), "
                   "logcat files, iOS backups (Manifest.db mapping, SMS/iMessage, call history, address book, device info) and generic SQLite "
                   "app databases. Never bypasses encryption or access controls.")
    input_types = ("mobile_backup", "directory", "file")
    output_types = ("findings", "tables", "timeline", "iocs")
    options = (Option("extract_ab", "bool", True, "Extract Android backup contents into the case work folder for analysis"),)

    def run(self, ctx):
        r = self.new_result(ctx)
        self.tabs = {k: [] for k in ("device_info", "messages", "calls", "contacts", "databases", "apps", "logcat", "media_locations")}
        t = ctx.target
        r.add_finding("Acquisition scope", UNSUPPORTED, "info", "observed")
        if t.is_file():
            with open(t, "rb") as fh:
                head = fh.read(16)
            if head.startswith(b"ANDROID BACKUP"):
                self._ab(ctx, r, t)
            elif head == b"SQLite format 3\x00":
                self._dbfile(r, t, t.name.lower())
            else:
                text = t.read_text(errors="replace")
                rows = M.parse_logcat(text)
                if rows:
                    self.tabs["logcat"] += rows
                else:
                    r.status = "error"
                    r.errors.append("unrecognised mobile artefact")
        elif (t / "Manifest.db").is_file() or (t / "Manifest.plist").is_file():
            self._ios(ctx, r, t)
        else:
            self._android_dir(ctx, r, t)
        for k, rows in self.tabs.items():
            r.add_table(k, rows)
        r.summary = {k: len(v) for k, v in self.tabs.items()}
        return r

    def _emit(self, r, kind, rows, src, platform):
        for x in rows:
            st = x.pop("stamp")
            x["time"] = st.iso()
            x["source"] = src
            if kind == "messages":
                self.tabs["messages"].append(x)
                r.add_event(st, f"mobile.{platform}", "SMS/iMessage", f"message_{x['direction']}", f"{x['direction']} {x.get('address')}: {str(x.get('body') or '')[:200]}", src)
                from dft.modules.threat_intelligence.ioc import extract_iocs
                for i in extract_iocs(str(x.get("body") or ""), include_private=False, limit=20):
                    r.add_ioc(i["type"], i["value"], f"message with {x.get('address')}")
            else:
                self.tabs["calls"].append(x)
                r.add_event(st, f"mobile.{platform}", "call log", f"call_{x['direction']}", f"{x['direction']} call {x['number']} ({x['duration_s']}s)", src)

    def _dbfile(self, r, p: Path, name: str, platform="android"):
        try:
            if name in ("mmssms.db",):
                self._emit(r, "messages", M.android_sms(p), str(p), platform)
            elif name in ("calllog.db", "contacts2.db"):
                self._emit(r, "calls", M.android_calls(p), str(p), platform)
                if name == "contacts2.db":
                    self.tabs["contacts"] += [{**c, "source": str(p)} for c in M.android_contacts(p)]
            elif name == "sms.db":
                self._emit(r, "messages", M.ios_sms(p), str(p), "ios")
            self.tabs["databases"] += M.sqlite_overview(p)
        except Exception as exc:
            r.warnings.append(f"{p.name}: {type(exc).__name__}: {exc}")

    def _android_dir(self, ctx, r, root: Path):
        dbs = [p for p in root.rglob("*") if p.is_file() and (p.suffix in (".db", ".sqlite", ".sqlite3") or p.name in ("mmssms.db",)) and is_sqlite(p)]
        for i, p in enumerate(dbs):
            ctx.check_cancel()
            ctx.progress(i * 90 // max(len(dbs), 1), p.name)
            self._dbfile(r, p, p.name.lower())
        for p in root.rglob("packages.list"):
            for line in p.read_text(errors="replace").splitlines():
                parts = line.split()
                if parts:
                    self.tabs["apps"].append({"package": parts[0], "uid": parts[1] if len(parts) > 1 else "", "data_dir": parts[3] if len(parts) > 3 else ""})
        for p in list(root.rglob("*logcat*.txt")) + list(root.rglob("logcat*")):
            if p.is_file():
                self.tabs["logcat"] += [{**x, "file": p.name} for x in M.parse_logcat(p.read_text(errors="replace"))]
        self._media(ctx, r, root)
        if self.tabs["messages"] or self.tabs["calls"]:
            r.add_finding("Communications recovered", f"{len(self.tabs['messages'])} messages, {len(self.tabs['calls'])} calls, "
                          f"{len(self.tabs['contacts'])} contacts", "info", "extracted")

    def _media(self, ctx, r, root: Path):
        from dft.modules.image_forensics import analysis as IA
        imgs = [p for p in root.rglob("*") if p.suffix.lower() in (".jpg", ".jpeg", ".heic") and p.is_file()][:2000]
        for p in imgs:
            try:
                img, _ = IA._open(p)
                ex = IA.exif_data(img)
                g = ex.pop("_gps_raw", None)
                if g:
                    dec = IA.gps_decimal(g)
                    if dec:
                        self.tabs["media_locations"].append({"file": str(p.relative_to(root)), "latitude": dec[0], "longitude": dec[1],
                                                             "taken": ex.get("DateTimeOriginal", ""), "device": f"{ex.get('Make', '')} {ex.get('Model', '')}".strip()})
            except Exception:
                continue
        if self.tabs["media_locations"]:
            r.add_finding("Location data in media", f"{len(self.tabs['media_locations'])} photo(s) carry GPS coordinates", "medium", "extracted")

    def _ab(self, ctx, r, path: Path):
        h = M.read_ab_header(path)
        self.tabs["device_info"].append({"property": "android_backup_version", "value": h["version"]})
        self.tabs["device_info"].append({"property": "compressed", "value": h["compressed"]})
        self.tabs["device_info"].append({"property": "encryption", "value": h["encryption"]})
        if h["encryption"] != "none":
            r.status = "partial"
            r.add_finding("Encrypted Android backup", "backup is encrypted; DFT does not attempt to bypass or crack it. Provide the decrypted backup.",
                          "medium", "observed")
            return
        tf = M.ab_tar(path)
        out = ctx.out_dir("android_backup") if ctx.opt("extract_ab") else Path(tempfile.mkdtemp(prefix="dft-ab-"))
        files = safe_extract_tar(tf, out)
        r.artifacts.append({"path": str(out), "description": f"extracted contents of {path.name} ({len(files)} files)"})
        for f in files:
            self.tabs["apps"].append({"package": f.relative_to(out).parts[1] if len(f.relative_to(out).parts) > 1 else "", "file": str(f.relative_to(out))})
        self._android_dir(ctx, r, out)

    def _ios(self, ctx, r, root: Path):
        info = M.ios_backup_info(root)
        apps = info.pop("installed_apps", [])
        self.tabs["device_info"] += [{"property": k, "value": str(v)} for k, v in info.items()]
        self.tabs["apps"] += [{"package": a} for a in apps]
        if info:
            r.add_finding("iOS device", f"{info.get('Device Name', info.get('DeviceName', '?'))} {info.get('Product Type', info.get('ProductType', ''))} "
                          f"iOS {info.get('Product Version', info.get('ProductVersion', '?'))}", "info", "extracted", **{k: str(v) for k, v in info.items()})
        if info.get("encrypted"):
            r.status = "partial"
            r.add_finding("Encrypted iOS backup", "Manifest.plist IsEncrypted=true; file contents are encrypted and will not be decrypted or cracked.",
                          "medium", "observed")
            return
        files = M.ios_files(root)
        mapping = {"HomeDomain-Library/SMS/sms.db": ("messages", M.ios_sms),
                   "HomeDomain-Library/CallHistoryDB/CallHistory.storedata": ("calls", M.ios_calls),
                   "WirelessDomain-Library/CallHistory/call_history.db": ("calls", M.ios_calls)}
        for key, (kind, fn) in mapping.items():
            if key in files:
                try:
                    self._emit(r, kind, fn(files[key]), key, "ios")
                except Exception as exc:
                    r.warnings.append(f"{key}: {exc}")
        ab = files.get("HomeDomain-Library/AddressBook/AddressBook.sqlitedb")
        if ab:
            self.tabs["contacts"] += [{**c, "source": "AddressBook"} for c in M.ios_contacts(ab)]
        for key, p in list(files.items())[:3000]:
            if is_sqlite(p) and key not in mapping:
                try:
                    for row in M.sqlite_overview(p, 50):
                        row["database"] = key
                        self.tabs["databases"].append(row)
                except Exception:
                    pass
        r.add_finding("iOS backup contents", f"{len(files)} files mapped via Manifest.db; {len(self.tabs['messages'])} messages, "
                      f"{len(self.tabs['calls'])} calls, {len(self.tabs['contacts'])} contacts", "info", "extracted")


MODULES = [MobileModule]
