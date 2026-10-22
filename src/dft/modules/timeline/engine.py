"""Unified, case-wide timeline: query, filter, correlate, display-zone rendering and export.

Stored events keep the normalized UTC value *and* the original timestamp,
its native precision and the timezone note. Display-zone conversion is a
presentation step only; exports always include the original columns.
Events whose UTC value could not be derived (e.g. local times with an
unknown offset) are kept and flagged, never dropped or guessed.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
from collections import Counter

from dft.core.timeutil import get_zone

COLUMNS = ["id", "ts_utc", "ts_display", "ts_original", "ts_precision", "tz_note", "evidence_id", "source", "artifact",
           "event_type", "description", "provenance", "analysis_id"]


def _parse(ts: str | None):
    if not ts:
        return None
    try:
        if len(ts) == 10:
            return dt.datetime.fromisoformat(ts).replace(tzinfo=dt.timezone.utc)
        return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def render(ts_utc: str | None, precision: str, zone: str | None) -> str:
    """Render a stored UTC timestamp in a display zone, preserving precision."""
    d = _parse(ts_utc)
    if d is None:
        return ""
    if not zone or zone.upper() == "UTC":
        return ts_utc
    z = get_zone(zone)
    loc = d.astimezone(z)
    if precision == "day":
        return ts_utc + " (date only, not zone-converted)"
    frac = {"100ns": "%f", "us": "%f", "ms": "ms", "10ms": "cs"}.get(precision)
    base = loc.strftime("%Y-%m-%dT%H:%M:%S")
    if frac == "%f":
        base += loc.strftime(".%f")
    elif frac == "ms":
        base += f".{loc.microsecond // 1000:03d}"
    elif frac == "cs":
        base += f".{loc.microsecond // 10000:02d}"
    return base + loc.strftime("%z")[:3] + ":" + loc.strftime("%z")[3:] + f" [{zone}]"


class Timeline:
    def __init__(self, db):
        self.db = db

    def query(self, case_id: str, start: str | None = None, end: str | None = None, sources: list[str] | None = None,
              evidence_ids: list[str] | None = None, event_types: list[str] | None = None, text: str | None = None,
              include_undated: bool = True, display_zone: str | None = None, limit: int = 100000, offset: int = 0,
              order: str = "asc") -> list[dict]:
        where, p = ["case_id=?"], [case_id]
        dated = []
        if start:
            dated.append("ts_utc >= ?")
            p.append(start)
        if end:
            dated.append("ts_utc <= ?")
            p.append(end if len(end) > 10 else end + "T23:59:59.999999Z")
        if dated:
            cond = " AND ".join(dated)
            where.append(f"(({cond}) OR ts_utc IS NULL)" if include_undated else f"({cond})")
        elif not include_undated:
            where.append("ts_utc IS NOT NULL")
        for col, vals in (("source", sources), ("evidence_id", evidence_ids), ("event_type", event_types)):
            if vals:
                where.append(f"{col} IN ({','.join('?' * len(vals))})")
                p += list(vals)
        if text:
            where.append("(description LIKE ? OR artifact LIKE ? OR provenance LIKE ?)")
            p += [f"%{text}%"] * 3
        direction = "DESC" if order == "desc" else "ASC"
        rows = self.db.q(f"""SELECT id, ts_utc, ts_original, ts_precision, tz_note, evidence_id, source, artifact, event_type,
                             description, provenance, analysis_id, data FROM timeline_events WHERE {' AND '.join(where)}
                             ORDER BY ts_utc IS NULL, ts_utc {direction}, id LIMIT ? OFFSET ?""", (*p, limit, offset))
        out = []
        for r in rows:
            d = dict(r)
            d["tz_uncertain"] = "UNKNOWN" in (d["tz_note"] or "")
            if not d["ts_utc"]:
                d["ts_display"] = "(undetermined - see original)"
            elif d["tz_uncertain"]:
                d["ts_display"] = d["ts_utc"].rstrip("Z") + " (source local time, offset unknown)"
            else:
                d["ts_display"] = render(d["ts_utc"], d["ts_precision"], display_zone)
            out.append(d)
        return out

    def facets(self, case_id: str) -> dict:
        f = {}
        for col in ("source", "event_type", "evidence_id", "artifact"):
            f[col] = [(r[0], r[1]) for r in self.db.q(f"SELECT {col}, COUNT(*) FROM timeline_events WHERE case_id=? GROUP BY {col} ORDER BY 2 DESC",
                                                      (case_id,))]
        r = self.db.q1("SELECT MIN(ts_utc), MAX(ts_utc), COUNT(*), SUM(ts_utc IS NULL) FROM timeline_events WHERE case_id=?", (case_id,))
        f["range"] = {"first": r[0], "last": r[1], "count": r[2], "undated": r[3] or 0}
        return f

    def histogram(self, case_id: str, bucket: str = "auto", **filters) -> list[dict]:
        rows = [r for r in self.query(case_id, include_undated=False, **filters)]
        stamps = [d for d in (_parse(r["ts_utc"]) for r in rows) if d]
        if not stamps:
            return []
        if bucket == "auto":
            span = (max(stamps) - min(stamps)).total_seconds()
            bucket = "minute" if span <= 6 * 3600 else "hour" if span <= 10 * 86400 else "day" if span <= 400 * 86400 else "month"
        fmt = {"minute": "%Y-%m-%dT%H:%M", "hour": "%Y-%m-%dT%H:00", "day": "%Y-%m-%d", "month": "%Y-%m"}[bucket]
        c = Counter((d.strftime(fmt), r["source"]) for d, r in zip(stamps, [r for r in rows if _parse(r["ts_utc"])]))
        buckets = {}
        for (b, src), n in c.items():
            e = buckets.setdefault(b, {"bucket": b, "total": 0, "by_source": {}})
            e["total"] += n
            e["by_source"][src] = n
        return [buckets[k] for k in sorted(buckets)]

    def correlate(self, case_id: str, window_seconds: int = 300, min_sources: int = 2, pivot_id: int | None = None,
                  limit_clusters: int = 500) -> list[dict]:
        """Group events from different sources/evidence that occur within ``window_seconds`` of each other.

        With ``pivot_id``, returns the events around that one event instead. Correlation is temporal
        proximity only - it is an analytical lead, not proof of causation.
        """
        rows = self.query(case_id, include_undated=False)
        evs = [(d, r) for r in rows if (d := _parse(r["ts_utc"]))]
        if pivot_id is not None:
            piv = next(((d, r) for d, r in evs if r["id"] == pivot_id), None)
            if not piv:
                return []
            w = dt.timedelta(seconds=window_seconds)
            near = [r for d, r in evs if abs(d - piv[0]) <= w]
            return [{"pivot": piv[1], "events": near, "sources": sorted({r["source"] for r in near})}]
        clusters, cur = [], []
        for d, r in evs:
            if cur and (d - cur[-1][0]).total_seconds() > window_seconds:
                clusters.append(cur)
                cur = []
            cur.append((d, r))
        if cur:
            clusters.append(cur)
        out = []
        for cl in clusters:
            srcs = {r["source"] for _, r in cl}
            evid = {r["evidence_id"] for _, r in cl}
            if len(srcs) >= min_sources or len(evid) >= min_sources:
                out.append({"start": cl[0][1]["ts_utc"], "end": cl[-1][1]["ts_utc"], "count": len(cl), "sources": sorted(srcs),
                            "evidence": sorted(e for e in evid if e), "events": [r for _, r in cl][:200]})
        out.sort(key=lambda c: (-len(c["sources"]), -c["count"]))
        return out[:limit_clusters]

    def export(self, case_id: str, fmt: str = "csv", **filters) -> str:
        rows = self.query(case_id, **filters)
        if fmt == "json":
            return json.dumps({"case_id": case_id, "generated_note": "ts_utc is normalized UTC; ts_original/ts_precision/tz_note preserve "
                               "the source representation", "filters": filters, "events": rows}, indent=2, default=str)
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=COLUMNS + ["data"], extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)
        return buf.getvalue()

    def add_manual(self, case_id: str, ts_utc: str, description: str, source: str = "investigator", evidence_id: str | None = None,
                   precision: str = "s") -> int:
        from dft.database.audit import audit
        with self.db.tx() as c:
            cur = c.execute("""INSERT INTO timeline_events (case_id, evidence_id, ts_utc, ts_original, ts_precision, tz_note, source,
                               artifact, event_type, description, provenance) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                            (case_id, evidence_id, ts_utc, ts_utc, precision, "entered by investigator (UTC)", source, "manual entry",
                             "annotation", description, "manual"))
            eid = cur.lastrowid
        audit(self.db, "timeline.manual_event", {"id": eid, "ts_utc": ts_utc, "description": description}, case_id)
        return eid
