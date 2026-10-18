"""Tamper-evident, hash-chained logs.

Each entry stores ``entry_hash = SHA-256(prev_hash || canonical_json(entry))``.
Chains are kept per case (audit log) and per evidence item (custody), so an
exported case carries independently verifiable chains.
Altering, deleting or reordering any row breaks the chain from that point on,
which :func:`verify_chain` detects. (This is tamper-*evident*, not
tamper-proof: someone with write access could rebuild the whole chain, so
exported reports also record the chain head hash at generation time.)
"""
from __future__ import annotations

import getpass
import hashlib
import json

from dft.core.timeutil import now_iso

GENESIS = "0" * 64
_GROUP = {"audit_log": "case_id", "custody": "evidence_id"}
_FIELDS = {
    "audit_log": ("timestamp", "case_id", "evidence_id", "actor", "action", "details"),
    "custody": ("evidence_id", "case_id", "timestamp", "action", "actor", "details"),
}


def current_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def _digest(prev: str, entry: dict) -> str:
    payload = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()


def _append(db, table: str, entry: dict) -> str:
    fields = _FIELDS[table]
    with db.tx() as c:
        entry = {k: ("" if entry.get(k) is None else str(entry.get(k))) for k in fields}
        g = _GROUP[table]
        row = c.execute(f"SELECT entry_hash FROM {table} WHERE COALESCE({g},'')=? ORDER BY id DESC LIMIT 1",
                        (entry[g],)).fetchone()
        prev = row[0] if row else GENESIS
        h = _digest(prev, entry)
        cols = ",".join(fields) + ",prev_hash,entry_hash"
        c.execute(f"INSERT INTO {table} ({cols}) VALUES ({','.join('?' * (len(fields) + 2))})",
                  [entry[k] for k in fields] + [prev, h])
    return h


def audit(db, action: str, details="", case_id=None, evidence_id=None, actor=None) -> str:
    if not isinstance(details, str):
        details = json.dumps(details, sort_keys=True, default=str)
    return _append(db, "audit_log", {"timestamp": now_iso(), "case_id": case_id, "evidence_id": evidence_id,
                                     "actor": actor or current_actor(), "action": action, "details": details})


def custody(db, evidence_id: str, case_id: str, action: str, details="", actor=None) -> str:
    if not isinstance(details, str):
        details = json.dumps(details, sort_keys=True, default=str)
    h = _append(db, "custody", {"evidence_id": evidence_id, "case_id": case_id, "timestamp": now_iso(),
                                "action": action, "actor": actor or current_actor(), "details": details})
    audit(db, f"custody:{action}", details, case_id, evidence_id, actor)
    return h


def verify_chain(db, table: str, group: str | None = None) -> dict:
    """Verify every chain in ``table`` (or only the chain for ``group``)."""
    fields = _FIELDS[table]
    g = _GROUP[table]
    where, params = ("", ())
    if group is not None:
        where, params = (f"WHERE COALESCE({g},'')=?", (group,))
    prev_by: dict[str, str] = {}
    n = 0
    for r in db.q(f"SELECT id, {','.join(fields)}, prev_hash, entry_hash FROM {table} {where} ORDER BY id", params):
        n += 1
        entry = {k: ("" if r[k] is None else str(r[k])) for k in fields}
        key = entry[g]
        prev = prev_by.get(key, GENESIS)
        if r["prev_hash"] != prev:
            return {"ok": False, "entries": n, "broken_at": r["id"], "chain": key,
                    "reason": "prev_hash mismatch (entry deleted, inserted or reordered)"}
        if _digest(prev, entry) != r["entry_hash"]:
            return {"ok": False, "entries": n, "broken_at": r["id"], "chain": key, "reason": "entry content altered"}
        prev_by[key] = r["entry_hash"]
    return {"ok": True, "entries": n, "chains": len(prev_by), "heads": prev_by}
