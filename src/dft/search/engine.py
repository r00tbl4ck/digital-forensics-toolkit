"""Global full-text search over everything a case contains (SQLite FTS5)."""
from __future__ import annotations

import json
import re

from dft.core.timeutil import now_iso

MAX_ROWS_INDEXED_PER_TABLE = 20000


def _fts_query(q: str) -> str:
    q = q.strip()
    if not q:
        return '""'
    # Advanced syntax pass-through when the user writes explicit operators/quotes.
    if re.search(r'["*]|\b(AND|OR|NOT|NEAR)\b', q):
        return q
    terms = re.findall(r"[^\s]+", q)
    return " AND ".join('"' + t.replace('"', '""') + '"' for t in terms)


class SearchEngine:
    def __init__(self, db):
        self.db = db

    def index_result(self, c, case_id: str, evidence_id: str | None, analysis_id: int, result) -> int:
        rows = []
        ev = evidence_id or ""
        mod = result.module
        for f in result.findings:
            rows.append((case_id, ev, "finding", f"{analysis_id}", f"[{mod}] {f.title}",
                         f"{f.description} {json.dumps(f.data, default=str)[:5000]}"))
        for t in result.tables:
            for i, r in enumerate(t.rows[:MAX_ROWS_INDEXED_PER_TABLE]):
                rows.append((case_id, ev, f"table:{mod}:{t.name}", f"{analysis_id}:{t.name}:{i}", f"[{mod}] {t.name}",
                             " ".join(str(v) for v in r.values() if v not in (None, ""))[:4000]))
        for e in result.events:
            rows.append((case_id, ev, "event", f"{analysis_id}", f"[{e.source}] {e.event_type}",
                         f"{e.ts_utc or e.ts_original} {e.description} {e.provenance}"))
        for i in result.iocs:
            rows.append((case_id, ev, "ioc", i.ioc_type, f"IOC {i.ioc_type}", f"{i.value} {i.context}"))
        c.executemany("INSERT INTO search_index(case_id,evidence_id,kind,ref,title,content) VALUES (?,?,?,?,?,?)", rows)
        return len(rows)

    def search(self, query: str, case_id: str | None = None, evidence_id: str | None = None, kinds: list[str] | None = None,
               limit: int = 500, record: bool = True) -> list[dict]:
        sql = ("SELECT case_id, evidence_id, kind, ref, title, snippet(search_index, 5, '[', ']', ' … ', 16) AS snippet, "
               "bm25(search_index) AS score FROM search_index WHERE search_index MATCH ?")
        p: list = [_fts_query(query)]
        if case_id:
            sql += " AND case_id = ?"
            p.append(case_id)
        if evidence_id:
            sql += " AND evidence_id = ?"
            p.append(evidence_id)
        if kinds:
            sql += " AND (" + " OR ".join("kind LIKE ?" for _ in kinds) + ")"
            p += [k + "%" for k in kinds]
        sql += " ORDER BY score LIMIT ?"
        p.append(limit)
        try:
            res = [dict(r) for r in self.db.q(sql, p)]
        except Exception as exc:  # malformed FTS syntax -> fall back to a phrase query
            import sqlite3
            if isinstance(exc, sqlite3.OperationalError):
                p[0] = '"' + query.replace('"', '""') + '"'
                res = [dict(r) for r in self.db.q(sql, p)]
            else:
                raise
        if record:
            with self.db.tx() as c:
                c.execute("INSERT INTO search_history(case_id,query,created_at,result_count) VALUES (?,?,?,?)",
                          (case_id, query, now_iso(), len(res)))
        return res

    def history(self, case_id: str | None = None, limit: int = 100) -> list[dict]:
        if case_id:
            return [dict(r) for r in self.db.q("SELECT * FROM search_history WHERE case_id=? ORDER BY id DESC LIMIT ?", (case_id, limit))]
        return [dict(r) for r in self.db.q("SELECT * FROM search_history ORDER BY id DESC LIMIT ?", (limit,))]

    def reindex_case(self, case_id: str):
        from dft.analysis.service import load_result
        with self.db.tx() as c:
            c.execute("DELETE FROM search_index WHERE case_id=?", (case_id,))
            for n in c.execute("SELECT id, content FROM case_notes WHERE case_id=?", (case_id,)).fetchall():
                c.execute("INSERT INTO search_index(case_id,evidence_id,kind,ref,title,content) VALUES (?,?,?,?,?,?)",
                          (case_id, "", "note", str(n[0]), "Investigation note", n[1]))
            for e in c.execute("SELECT * FROM evidence WHERE case_id=?", (case_id,)).fetchall():
                c.execute("INSERT INTO search_index(case_id,evidence_id,kind,ref,title,content) VALUES (?,?,?,?,?,?)",
                          (case_id, e["id"], "evidence", e["id"], f"Evidence {e['name']}",
                           " ".join(str(x) for x in (e["name"], e["description"], e["source_path"], e["md5"], e["sha256"], e["notes"]) if x)))
            for a in c.execute("SELECT id, evidence_id FROM analyses WHERE case_id=? AND result IS NOT NULL", (case_id,)).fetchall():
                res = load_result(self.db, a["id"])
                if res:
                    self.index_result(c, case_id, a["evidence_id"], a["id"], res)
