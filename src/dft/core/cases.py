"""Investigation (case) management."""
from __future__ import annotations

import json
import secrets
import zipfile
from pathlib import Path

from dft.core.config import cases_root
from dft.core.errors import ValidationError
from dft.core.safety import safe_join, validate_text
from dft.core.timeutil import now_iso
from dft.database.audit import audit, current_actor, verify_chain

CASE_STATUSES = ("open", "in_progress", "closed", "archived")
_CASE_TABLES = ("cases", "case_notes", "evidence", "custody", "audit_log", "analyses", "findings",
                "timeline_events", "iocs", "ioc_sightings", "ioc_relations", "reports")


def case_dir(case_id: str) -> Path:
    d = safe_join(cases_root(), case_id)
    for sub in ("evidence", "work", "reports", "exports"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    return d


class CaseManager:
    def __init__(self, db):
        self.db = db

    def create(self, name: str, description: str = "", investigator: str = "", organization: str = "",
               priority: str = "normal", tags: str = "") -> dict:
        name = validate_text(name, "case name", 200, required=True)
        description = validate_text(description, "description", 20000)
        investigator = validate_text(investigator, "investigator", 200)
        case_id = f"CASE-{now_iso()[:10].replace('-', '')}-{secrets.token_hex(3).upper()}"
        ts = now_iso()
        with self.db.tx() as c:
            c.execute("INSERT INTO cases(id,name,description,investigator,organization,status,priority,tags,created_at,updated_at)"
                      " VALUES (?,?,?,?,?,'open',?,?,?,?)",
                      (case_id, name, description, investigator, validate_text(organization, "organization", 200),
                       priority, validate_text(tags, "tags", 500), ts, ts))
        case_dir(case_id)
        audit(self.db, "case_created", {"name": name, "investigator": investigator}, case_id, actor=investigator or None)
        return self.get(case_id)

    def get(self, case_id: str) -> dict | None:
        r = self.db.q1("SELECT * FROM cases WHERE id=?", (case_id,))
        return dict(r) if r else None

    def require(self, case_id: str) -> dict:
        c = self.get(case_id)
        if not c:
            raise ValidationError(f"unknown case {case_id}")
        return c

    def list(self, status: str | None = None, search: str | None = None, include_archived: bool = True) -> list[dict]:
        sql, p = "SELECT c.*, (SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.id) AS evidence_count FROM cases c WHERE 1=1", []
        if status:
            sql += " AND status=?"
            p.append(status)
        elif not include_archived:
            sql += " AND status!='archived'"
        if search:
            sql += " AND (id LIKE ? OR name LIKE ? OR description LIKE ? OR investigator LIKE ? OR tags LIKE ?)"
            p += [f"%{search}%"] * 5
        sql += " ORDER BY created_at DESC"
        return [dict(r) for r in self.db.q(sql, p)]

    def update(self, case_id: str, **fields) -> dict:
        allowed = {"name", "description", "investigator", "organization", "priority", "tags", "conclusions", "status"}
        bad = set(fields) - allowed
        if bad:
            raise ValidationError(f"cannot update fields: {bad}")
        if "status" in fields and fields["status"] not in CASE_STATUSES:
            raise ValidationError(f"invalid status {fields['status']}")
        for k, v in list(fields.items()):
            fields[k] = validate_text(v, k, 50000)
        self.require(case_id)
        sets = ", ".join(f"{k}=?" for k in fields)
        with self.db.tx() as c:
            c.execute(f"UPDATE cases SET {sets}, updated_at=? WHERE id=?", [*fields.values(), now_iso(), case_id])
        audit(self.db, "case_updated", {k: (v if len(v) < 200 else v[:200] + "...") for k, v in fields.items()}, case_id)
        return self.get(case_id)

    def set_status(self, case_id: str, status: str) -> dict:
        old = self.require(case_id)["status"]
        res = self.update(case_id, status=status)
        action = {"archived": "case_archived", "open": "case_reopened" if old in ("closed", "archived") else "case_status"}.get(status, "case_status")
        audit(self.db, action, {"from": old, "to": status}, case_id)
        return res

    def archive(self, case_id: str):
        return self.set_status(case_id, "archived")

    def reopen(self, case_id: str):
        return self.set_status(case_id, "open")

    def add_note(self, case_id: str, content: str, author: str = "") -> int:
        self.require(case_id)
        content = validate_text(content, "note", 100000, required=True)
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO case_notes(case_id,author,created_at,content) VALUES (?,?,?,?)",
                            (case_id, author or current_actor(), now_iso(), content))
            nid = cur.lastrowid
            c.execute("INSERT INTO search_index(case_id,evidence_id,kind,ref,title,content) VALUES (?,?,?,?,?,?)",
                      (case_id, "", "note", str(nid), "Investigation note", content))
        audit(self.db, "note_added", {"note_id": nid, "chars": len(content)}, case_id)
        return nid

    def notes(self, case_id: str) -> list[dict]:
        return [dict(r) for r in self.db.q("SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at", (case_id,))]

    def history(self, case_id: str) -> list[dict]:
        return [dict(r) for r in self.db.q("SELECT * FROM audit_log WHERE case_id=? ORDER BY id", (case_id,))]

    def stats(self, case_id: str) -> dict:
        one = lambda sql: self.db.q1(sql, (case_id,))[0]
        return {
            "evidence": one("SELECT COUNT(*) FROM evidence WHERE case_id=?"),
            "analyses": one("SELECT COUNT(*) FROM analyses WHERE case_id=?"),
            "findings": one("SELECT COUNT(*) FROM findings WHERE case_id=?"),
            "high_findings": one("SELECT COUNT(*) FROM findings WHERE case_id=? AND severity IN ('high','critical')"),
            "events": one("SELECT COUNT(*) FROM timeline_events WHERE case_id=?"),
            "iocs": one("SELECT COUNT(*) FROM iocs WHERE case_id=?"),
            "reports": one("SELECT COUNT(*) FROM reports WHERE case_id=?"),
            "notes": one("SELECT COUNT(*) FROM case_notes WHERE case_id=?"),
        }

    # -- export / import --------------------------------------------------
    def export_case(self, case_id: str, dest: str | Path, include_evidence: bool = False) -> Path:
        """Write a self-contained ``.dftcase`` (zip) with all case records.

        Evidence copies are only included when requested; their hashes are in
        the records either way so the receiver can verify them.
        """
        self.require(case_id)
        dest = Path(dest)
        data = {"format": "dftcase", "version": 1, "exported_at": now_iso(), "case_id": case_id, "tables": {}}
        ev_ids = [r[0] for r in self.db.q("SELECT id FROM evidence WHERE case_id=?", (case_id,))]
        for t in _CASE_TABLES:
            if t == "ioc_sightings":
                rows = self.db.q("SELECT s.* FROM ioc_sightings s JOIN iocs i ON i.id=s.ioc_id WHERE i.case_id=? ORDER BY s.id", (case_id,))
            elif t == "cases":
                rows = self.db.q("SELECT * FROM cases WHERE id=?", (case_id,))
            else:
                rows = self.db.q(f"SELECT * FROM {t} WHERE case_id=? ORDER BY id", (case_id,))
            out = []
            for r in rows:
                d = dict(r)
                if t == "analyses" and d.get("result") is not None:
                    import base64
                    d["result"] = base64.b64encode(d["result"]).decode()
                out.append(d)
            data["tables"][t] = out
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("case.json", json.dumps(data, indent=1, default=str))
            if include_evidence:
                for ev in data["tables"]["evidence"]:
                    p = Path(ev["storage_path"])
                    if ev["storage_mode"] == "copy" and p.is_file():
                        zf.write(p, f"evidence/{ev['id']}/{p.name}")
        audit(self.db, "case_exported", {"path": str(dest), "include_evidence": include_evidence, "evidence_items": len(ev_ids)}, case_id)
        return dest

    def import_case(self, src: str | Path) -> str:
        import base64
        from dft.core.hashing import hash_file
        from dft.core.safety import make_readonly
        with zipfile.ZipFile(src) as zf:
            data = json.loads(zf.read("case.json"))
            if data.get("format") != "dftcase":
                raise ValidationError("not a DFT case export")
            case_id = data["case_id"]
            if self.get(case_id):
                raise ValidationError(f"case {case_id} already exists in this database")
            cdir = case_dir(case_id)
            ev_paths = {}
            for name in zf.namelist():
                if name.startswith("evidence/") and not name.endswith("/"):
                    parts = name.split("/")
                    target = safe_join(cdir / "evidence", *parts[1:])
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if not target.exists():      # an existing copy is never overwritten; it is hash-checked below
                        with zf.open(name) as s, open(target, "wb") as d:
                            while ch := s.read(1 << 20):
                                d.write(ch)
                        make_readonly(target)
                    ev_paths[parts[1]] = target
        id_maps: dict[str, dict] = {"analyses": {}, "iocs": {}}
        with self.db.tx() as c:
            for t in _CASE_TABLES:
                for row in data["tables"].get(t, []):
                    row = dict(row)
                    old_id = row.get("id")
                    if t not in ("cases", "evidence"):
                        row.pop("id", None)
                    if t == "evidence" and row["id"] in ev_paths:
                        row["storage_path"] = str(ev_paths[row["id"]])
                    if t == "analyses" and row.get("result"):
                        row["result"] = base64.b64decode(row["result"])
                    for col, mp in (("analysis_id", "analyses"), ("ioc_id", "iocs"), ("src_ioc", "iocs"), ("dst_ioc", "iocs")):
                        if row.get(col) is not None:
                            row[col] = id_maps[mp].get(row[col], row[col])
                    cols = ",".join(row)
                    cur = c.execute(f"INSERT INTO {t} ({cols}) VALUES ({','.join('?' * len(row))})", list(row.values()))
                    if t in id_maps:
                        id_maps[t][old_id] = cur.lastrowid
        # rebuild search index for imported case
        from dft.search.engine import SearchEngine
        SearchEngine(self.db).reindex_case(case_id)
        chain = verify_chain(self.db, "audit_log", case_id)
        mismatches = []
        for eid, p in ev_paths.items():
            rec = self.db.q1("SELECT sha256 FROM evidence WHERE id=?", (eid,))
            if rec and hash_file(p, ["sha256"])["sha256"] != rec[0]:
                mismatches.append(eid)
        audit(self.db, "case_imported", {"source": str(src), "imported_audit_chain_ok": chain["ok"],
                                         "evidence_hash_mismatches": mismatches}, case_id)
        if mismatches:
            raise ValidationError(f"imported evidence failed hash verification: {mismatches}")
        return case_id
