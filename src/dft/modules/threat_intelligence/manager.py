"""IOC management: listing, search, correlation, relationships, export."""
from __future__ import annotations

import csv
import io
import json
from urllib.parse import urlparse

from dft.database.audit import audit


class IOCManager:
    def __init__(self, db):
        self.db = db

    def list(self, case_id: str | None = None, ioc_type: str | None = None, search: str | None = None) -> list[dict]:
        sql = ("SELECT i.*, COUNT(s.id) AS sightings, COUNT(DISTINCT s.evidence_id) AS evidence_count, "
               "GROUP_CONCAT(DISTINCT s.module) AS modules FROM iocs i LEFT JOIN ioc_sightings s ON s.ioc_id=i.id WHERE 1=1")
        p = []
        if case_id:
            sql += " AND i.case_id=?"
            p.append(case_id)
        if ioc_type:
            sql += " AND i.ioc_type=?"
            p.append(ioc_type)
        if search:
            sql += " AND i.value LIKE ?"
            p.append(f"%{search}%")
        return [dict(r) for r in self.db.q(sql + " GROUP BY i.id ORDER BY evidence_count DESC, sightings DESC, i.value", p)]

    def sightings(self, ioc_id: int) -> list[dict]:
        return [dict(r) for r in self.db.q("SELECT * FROM ioc_sightings WHERE ioc_id=? ORDER BY id", (ioc_id,))]

    def add_manual(self, case_id: str, ioc_type: str, value: str, context: str = "manually added") -> int:
        from dft.core.timeutil import now_iso
        with self.db.tx() as c:
            c.execute("INSERT INTO iocs(case_id,ioc_type,value,first_seen) VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                      (case_id, ioc_type, value.strip(), now_iso()))
            iid = c.execute("SELECT id FROM iocs WHERE case_id=? AND ioc_type=? AND value=?", (case_id, ioc_type, value.strip())).fetchone()[0]
            c.execute("INSERT INTO ioc_sightings(ioc_id,module,context) VALUES (?,?,?)", (iid, "manual", context))
        audit(self.db, "ioc_added", {"type": ioc_type, "value": value}, case_id)
        return iid

    def correlate(self, case_id: str | None = None) -> list[dict]:
        """IOCs observed in more than one evidence item (or more than one case if case_id is None)."""
        if case_id:
            rows = self.db.q("""SELECT i.ioc_type, i.value, COUNT(DISTINCT s.evidence_id) n,
                                GROUP_CONCAT(DISTINCT s.evidence_id) evidence, GROUP_CONCAT(DISTINCT s.module) modules
                                FROM iocs i JOIN ioc_sightings s ON s.ioc_id=i.id WHERE i.case_id=? AND s.evidence_id IS NOT NULL
                                GROUP BY i.id HAVING n > 1 ORDER BY n DESC""", (case_id,))
        else:
            rows = self.db.q("""SELECT ioc_type, value, COUNT(DISTINCT case_id) n, GROUP_CONCAT(DISTINCT case_id) cases
                                FROM iocs GROUP BY ioc_type, value HAVING n > 1 ORDER BY n DESC""")
        return [dict(r) for r in rows]

    def _id(self, c, case_id, t, v):
        r = c.execute("SELECT id FROM iocs WHERE case_id=? AND ioc_type=? AND value=?", (case_id, t, v)).fetchone()
        return r[0] if r else None

    def build_relations(self, case_id: str, analysis_id: int | None = None, result=None):
        with self.db.tx() as c:
            iocs = c.execute("SELECT id, ioc_type, value FROM iocs WHERE case_id=?", (case_id,)).fetchall()
            for r in iocs:
                if r["ioc_type"] == "url":
                    host = (urlparse(r["value"]).hostname or "").lower()
                    for t in ("domain", "ipv4", "ipv6"):
                        did = self._id(c, case_id, t, host)
                        if did:
                            c.execute("INSERT OR IGNORE INTO ioc_relations(case_id,src_ioc,dst_ioc,relation,source) VALUES (?,?,?,?,?)",
                                      (case_id, r["id"], did, "url_host", "derived"))
                elif r["ioc_type"] == "email":
                    did = self._id(c, case_id, "domain", r["value"].split("@", 1)[1])
                    if did:
                        c.execute("INSERT OR IGNORE INTO ioc_relations(case_id,src_ioc,dst_ioc,relation,source) VALUES (?,?,?,?,?)",
                                  (case_id, r["id"], did, "email_domain", "derived"))
            if result is not None:
                t = result.table("dns_answers")
                for row in (t.rows if t else []):
                    q, a, typ = row.get("query", "").lower(), row.get("answer", ""), row.get("type", "")
                    it = "ipv4" if typ == "A" else "ipv6" if typ == "AAAA" else "domain" if typ == "CNAME" else None
                    if not it:
                        continue
                    s, d = self._id(c, case_id, "domain", q), self._id(c, case_id, it, a.lower() if it == "domain" else a)
                    if s and d:
                        c.execute("INSERT OR IGNORE INTO ioc_relations(case_id,src_ioc,dst_ioc,relation,source) VALUES (?,?,?,?,?)",
                                  (case_id, s, d, f"resolves_to({typ})", f"analysis {analysis_id}"))

    def relations(self, case_id: str) -> list[dict]:
        return [dict(r) for r in self.db.q("""SELECT r.relation, r.source, a.ioc_type src_type, a.value src, b.ioc_type dst_type, b.value dst
                                              FROM ioc_relations r JOIN iocs a ON a.id=r.src_ioc JOIN iocs b ON b.id=r.dst_ioc
                                              WHERE r.case_id=? ORDER BY a.value""", (case_id,))]

    def export(self, case_id: str, fmt: str = "csv") -> str:
        rows = self.list(case_id)
        if fmt == "json":
            return json.dumps({"case_id": case_id, "iocs": rows, "relations": self.relations(case_id)}, indent=2, default=str)
        if fmt == "stix":
            return json.dumps(self.to_stix(case_id, rows), indent=2)
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["ioc_type", "value", "sightings", "evidence_count", "modules", "first_seen"],
                           extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
        return buf.getvalue()

    def to_stix(self, case_id, rows) -> dict:
        import uuid
        from dft.core.timeutil import now_iso
        pat = {"ipv4": "ipv4-addr:value", "ipv6": "ipv6-addr:value", "domain": "domain-name:value", "url": "url:value",
               "email": "email-addr:value", "md5": "file:hashes.MD5", "sha1": "file:hashes.'SHA-1'", "sha256": "file:hashes.'SHA-256'"}
        objs = []
        ts = now_iso()[:23] + "Z"
        for r in rows:
            if r["ioc_type"] not in pat:
                continue
            v = r["value"].replace("\\", "\\\\").replace("'", "\\'")
            objs.append({"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, case_id + r['ioc_type'] + r['value'])}",
                         "created": ts, "modified": ts, "name": f"{r['ioc_type']}: {r['value']}",
                         "pattern": f"[{pat[r['ioc_type']]} = '{v}']", "pattern_type": "stix", "valid_from": ts,
                         "description": f"Extracted by DFT from case {case_id}; observed in {r['evidence_count']} evidence item(s). Not verified as malicious."})
        return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}
