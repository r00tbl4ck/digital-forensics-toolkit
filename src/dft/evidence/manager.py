"""Evidence registration, storage, verification and chain of custody.

Storage policy
--------------
* ``copy``      - a file up to ``copy_threshold_bytes`` is copied into the
                  case's controlled evidence store, the copy is hash-verified
                  against the source and made read-only. Analysis uses the copy.
* ``reference`` - large files (disk/memory images) and directories are not
                  copied; they are opened strictly read-only in place. Their
                  hashes (or a directory manifest hash) are recorded so they
                  can be re-verified at any time.

Neither mode modifies the original. Registering a file is a *logical*
acquisition of that file; it is not a bit-for-bit image of the medium it
came from (see :mod:`dft.acquisition.imaging` for that).
"""
from __future__ import annotations

import shutil
from pathlib import Path

from dft.core.cases import case_dir
from dft.core.errors import EvidenceIntegrityError, ValidationError
from dft.core.hashing import ALGORITHMS, hash_directory, hash_file
from dft.core.safety import make_readonly, safe_join, sanitize_filename, validate_text
from dft.core.timeutil import now_iso
from dft.database.audit import audit, current_actor, custody

EVIDENCE_TYPES = {
    "file": "Individual file",
    "directory": "Directory (logical collection)",
    "disk_image": "Disk image",
    "removable_media_image": "Removable storage image",
    "memory_dump": "Memory dump",
    "network_capture": "Network capture (PCAP/PCAPNG)",
    "log_file": "Log file",
    "browser_db": "Browser database / profile",
    "mobile_backup": "Mobile backup / logical export",
    "document": "Document",
    "image": "Image / photo",
    "executable": "Executable / suspected malware",
    "windows_artifact": "Windows artifact (hive, EVTX, LNK, prefetch...)",
    "other": "Other",
}

ACQUISITION_TYPES = (
    "logical (file copy)",
    "logical (directory collection)",
    "physical (bit-for-bit image)",
    "memory acquisition",
    "network capture",
    "live triage",
    "provided by third party",
)

EVIDENCE_STATUSES = ("registered", "verified", "in_analysis", "verification_failed", "released", "archived")


def guess_evidence_type(path: Path) -> str:
    if path.is_dir():
        if (path / "Manifest.db").exists() or (path / "Manifest.plist").exists():
            return "mobile_backup"
        if (path / "History").exists() or (path / "places.sqlite").exists():
            return "browser_db"
        return "directory"
    from dft.modules.file_forensics.identify import identify_file
    info = identify_file(path)
    cat = info.get("category")
    name = path.name.lower()
    ext = path.suffix.lower()
    if cat == "network":
        return "network_capture"
    if cat == "memory" or ext in (".mem", ".vmem", ".lime", ".raw") and path.stat().st_size >= 64 << 20 and cat != "disk_image":
        return "memory_dump"
    if cat == "disk_image":
        return "disk_image"
    if cat == "mobile":
        return "mobile_backup"
    if cat == "executable":
        return "executable"
    if cat == "image":
        return "image"
    if cat == "document":
        return "document"
    if cat in ("windows_artifact",) or ext in (".evtx", ".pf", ".lnk"):
        return "windows_artifact"
    if cat == "log" or ext in (".log",) or name in ("auth.log", "secure", "syslog", "messages", "wtmp", "btmp"):
        return "log_file"
    if cat == "database" and name in ("history", "places.sqlite", "cookies", "cookies.sqlite", "web data", "login data"):
        return "browser_db"
    if cat == "database" and name in ("mmssms.db", "contacts2.db", "calllog.db", "sms.db", "manifest.db"):
        return "mobile_backup"
    return "file"


class EvidenceManager:
    def __init__(self, db):
        self.db = db

    # -- registration -----------------------------------------------------
    def register(self, case_id: str, path: str | Path, name: str = "", description: str = "",
                 evidence_type: str | None = None, category: str = "", acquisition_type: str | None = None,
                 acquisition_method: str = "", acquired_at: str = "", acquired_by: str = "",
                 source_timezone: str = "", notes: str = "", storage_mode: str | None = None,
                 progress=None, cancelled=None) -> dict:
        case = self.db.q1("SELECT id, status FROM cases WHERE id=?", (case_id,))
        if not case:
            raise ValidationError(f"unknown case {case_id}")
        if case["status"] == "archived":
            raise ValidationError("case is archived; reopen it before adding evidence")
        src = Path(path).expanduser()
        if not src.exists():
            raise ValidationError(f"evidence path does not exist: {src}")
        if src.is_symlink():
            src = src.resolve()
        src = src.resolve()
        if evidence_type is None:
            evidence_type = guess_evidence_type(src)
        if evidence_type not in EVIDENCE_TYPES:
            raise ValidationError(f"unknown evidence type {evidence_type}")
        if source_timezone:
            from dft.core.timeutil import get_zone
            if get_zone(source_timezone) is None:
                raise ValidationError(f"unknown timezone {source_timezone}")
        name = validate_text(name or src.name, "name", 300, required=True)
        is_dir = src.is_dir()
        if acquisition_type is None:
            acquisition_type = "logical (directory collection)" if is_dir else (
                "physical (bit-for-bit image)" if evidence_type in ("disk_image", "removable_media_image") else
                "memory acquisition" if evidence_type == "memory_dump" else
                "network capture" if evidence_type == "network_capture" else "logical (file copy)")
        size = sum(p.stat().st_size for p in src.rglob("*") if p.is_file() and not p.is_symlink()) if is_dir else src.stat().st_size
        threshold = int(self.db.get_setting("copy_threshold_bytes"))
        if storage_mode is None:
            storage_mode = "reference" if is_dir or size > threshold else "copy"
        if storage_mode not in ("copy", "reference"):
            raise ValidationError("storage_mode must be copy or reference")
        if is_dir and storage_mode == "copy":
            raise ValidationError("directories are registered by reference with a manifest hash")

        with self.db.tx() as c:
            n = c.execute("SELECT COUNT(*) FROM evidence WHERE case_id=?", (case_id,)).fetchone()[0] + 1
            ev_id = f"{case_id}-EV{n:03d}"
            while c.execute("SELECT 1 FROM evidence WHERE id=?", (ev_id,)).fetchone():
                n += 1
                ev_id = f"{case_id}-EV{n:03d}"
            # reserve the id
            c.execute("INSERT INTO evidence(id,case_id,name,evidence_type,source_path,storage_path,storage_mode,"
                      "acquisition_type,registered_at,status) VALUES (?,?,?,?,?,?,?,?,?, 'registering')",
                      (ev_id, case_id, name, evidence_type, str(src), str(src), storage_mode, acquisition_type, now_iso()))
        try:
            hashes, manifest = {}, None
            storage = src
            if is_dir:
                m = hash_directory(src, ("sha256",), cancelled=cancelled)
                manifest = m["manifest_sha256"]
            else:
                total = max(size, 1)
                hashes = hash_file(src, ALGORITHMS, progress=(lambda d: progress(int(d * 50 / total), "hashing source")) if progress else None,
                                   cancelled=cancelled)
                if storage_mode == "copy":
                    dest_dir = safe_join(case_dir(case_id) / "evidence", ev_id)
                    dest_dir.mkdir(parents=True, exist_ok=True)
                    storage = dest_dir / sanitize_filename(src.name)
                    shutil.copyfile(src, storage)
                    if progress:
                        progress(75, "verifying working copy")
                    copy_hashes = hash_file(storage, ALGORITHMS, cancelled=cancelled)
                    if copy_hashes != hashes:
                        storage.unlink(missing_ok=True)
                        raise EvidenceIntegrityError("working copy hash does not match source - copy aborted")
                    make_readonly(storage)
            with self.db.tx() as c:
                c.execute("""UPDATE evidence SET description=?, category=?, storage_path=?, acquisition_method=?, acquired_at=?,
                             acquired_by=?, source_timezone=?, size=?, md5=?, sha1=?, sha256=?, sha512=?, blake2b=?,
                             manifest_sha256=?, status='registered', notes=? WHERE id=?""",
                          (validate_text(description, "description", 20000), validate_text(category, "category", 200), str(storage),
                           validate_text(acquisition_method, "acquisition method", 2000), acquired_at, acquired_by or current_actor(),
                           source_timezone, size, hashes.get("md5"), hashes.get("sha1"), hashes.get("sha256"),
                           hashes.get("sha512"), hashes.get("blake2b"), manifest, validate_text(notes, "notes", 20000), ev_id))
                c.execute("INSERT INTO search_index(case_id,evidence_id,kind,ref,title,content) VALUES (?,?,?,?,?,?)",
                          (case_id, ev_id, "evidence", ev_id, f"Evidence {name}",
                           " ".join(filter(None, [name, description, str(src), evidence_type, hashes.get("md5"),
                                                  hashes.get("sha1"), hashes.get("sha256"), notes]))))
        except BaseException:
            with self.db.tx() as c:
                c.execute("DELETE FROM evidence WHERE id=?", (ev_id,))
            raise
        custody(self.db, ev_id, case_id, "registered", {
            "source_path": str(src), "storage_mode": storage_mode, "storage_path": str(storage),
            "acquisition_type": acquisition_type, "size": size, "hashes": hashes, "manifest_sha256": manifest,
        }, actor=acquired_by or None)
        if progress:
            progress(100, "registered")
        return self.get(ev_id)

    # -- queries ----------------------------------------------------------
    def get(self, ev_id: str) -> dict | None:
        r = self.db.q1("SELECT * FROM evidence WHERE id=?", (ev_id,))
        return dict(r) if r else None

    def require(self, ev_id: str) -> dict:
        e = self.get(ev_id)
        if not e:
            raise ValidationError(f"unknown evidence {ev_id}")
        return e

    def list(self, case_id: str | None = None, evidence_type: str | None = None, search: str | None = None) -> list[dict]:
        sql, p = "SELECT * FROM evidence WHERE status!='registering'", []
        if case_id:
            sql += " AND case_id=?"
            p.append(case_id)
        if evidence_type:
            sql += " AND evidence_type=?"
            p.append(evidence_type)
        if search:
            sql += " AND (name LIKE ? OR description LIKE ? OR sha256 LIKE ? OR md5 LIKE ? OR source_path LIKE ?)"
            p += [f"%{search}%"] * 5
        return [dict(r) for r in self.db.q(sql + " ORDER BY registered_at", p)]

    def update(self, ev_id: str, **fields) -> dict:
        allowed = {"description", "category", "notes", "status", "acquisition_method", "source_timezone", "name"}
        if set(fields) - allowed:
            raise ValidationError(f"cannot update {set(fields) - allowed} (hashes and paths are immutable)")
        if "status" in fields and fields["status"] not in EVIDENCE_STATUSES:
            raise ValidationError("invalid evidence status")
        ev = self.require(ev_id)
        with self.db.tx() as c:
            c.execute(f"UPDATE evidence SET {', '.join(k + '=?' for k in fields)} WHERE id=?", [*fields.values(), ev_id])
        custody(self.db, ev_id, ev["case_id"], "record_updated", fields)
        return self.get(ev_id)

    def record_access(self, ev_id: str, purpose: str, actor: str | None = None):
        ev = self.require(ev_id)
        custody(self.db, ev_id, ev["case_id"], "accessed", {"purpose": purpose}, actor)

    def custody_chain(self, ev_id: str) -> list[dict]:
        return [dict(r) for r in self.db.q("SELECT * FROM custody WHERE evidence_id=? ORDER BY id", (ev_id,))]

    def transfer(self, ev_id: str, from_person: str, to_person: str, reason: str, location: str = ""):
        ev = self.require(ev_id)
        custody(self.db, ev_id, ev["case_id"], "custody_transfer",
                {"from": from_person, "to": to_person, "reason": reason, "location": location})

    def analysis_path(self, ev_id: str) -> Path:
        """Path modules should read from: the verified copy, or the read-only original."""
        ev = self.require(ev_id)
        p = Path(ev["storage_path"])
        if not p.exists():
            raise ValidationError(f"evidence storage path is missing: {p}")
        return p

    # -- verification -----------------------------------------------------
    def verify(self, ev_id: str, progress=None, cancelled=None) -> dict:
        ev = self.require(ev_id)
        p = Path(ev["storage_path"])
        result = {"evidence_id": ev_id, "path": str(p), "checked_at": now_iso()}
        if not p.exists():
            result.update(ok=False, reason="storage path missing")
        elif p.is_dir():
            m = hash_directory(p, ("sha256",), cancelled=cancelled)
            result.update(ok=m["manifest_sha256"] == ev["manifest_sha256"], expected=ev["manifest_sha256"],
                          actual=m["manifest_sha256"], method="directory manifest sha256", file_count=m["file_count"])
        else:
            algs = [a for a in ALGORITHMS if ev.get(a)]
            size = max(p.stat().st_size, 1)
            actual = hash_file(p, algs, progress=(lambda d: progress(int(d * 100 / size), "verifying")) if progress else None,
                               cancelled=cancelled)
            mism = [a for a in algs if actual[a] != ev[a]]
            result.update(ok=not mism, algorithms=algs, mismatched=mism, actual=actual,
                          expected={a: ev[a] for a in algs})
        status = "verified" if result["ok"] else "verification_failed"
        with self.db.tx() as c:
            c.execute("UPDATE evidence SET last_verified_at=?, last_verify_result=?, status=? WHERE id=?",
                      (result["checked_at"], "PASS" if result["ok"] else "FAIL", status, ev_id))
        custody(self.db, ev_id, ev["case_id"], "verified" if result["ok"] else "VERIFICATION_FAILED",
                {k: v for k, v in result.items() if k in ("ok", "mismatched", "method", "reason", "algorithms")})
        return result

    def verify_all(self, case_id: str, progress=None, cancelled=None) -> list[dict]:
        evs = self.list(case_id)
        out = []
        for i, e in enumerate(evs):
            if progress:
                progress(int(i * 100 / max(len(evs), 1)), f"verifying {e['id']}")
            out.append(self.verify(e["id"], cancelled=cancelled))
        return out
