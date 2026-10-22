"""Report generation: HTML, PDF, JSON and CSV (zip bundle)."""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import mimetypes
import zipfile
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from dft.core.cases import case_dir
from dft.core.safety import sanitize_filename
from dft.core.timeutil import now_iso
from dft.database.audit import audit, current_actor
from dft.modules.threat_intelligence.ioc import defang as _defang
from dft.reporting import charts
from dft.reporting.builder import gather

FORMATS = ("html", "pdf", "json", "csv")
LAYER_NOTES = {
    "observed": "Facts directly visible in the evidence or in tool output, without interpretation.",
    "extracted": "Information parsed, decoded or recovered from evidence structures by the listed module.",
    "interpretation": "Rule-based or analytical assessments. These are leads that require examiner validation.",
    "conclusion": "Conclusions recorded by the investigator, and module findings explicitly marked as conclusions.",
}


def defang(t: str, v: str) -> str:
    return _defang(v) if t in ("url", "domain", "ipv4", "ipv6", "email") else v


def _charts(r: dict) -> dict:
    sev = [(k, r["severity_counts"].get(k, 0)) for k in ("critical", "high", "medium", "low", "info") if r["severity_counts"].get(k)]
    mods = sorted(r["module_counts"].items(), key=lambda x: -x[1])[:10]
    return {"severity": charts.bar_chart(sev, "Findings by severity", 460, colors=charts.SEV_COLORS),
            "modules": charts.bar_chart(mods, "Findings by module", 520),
            "iocs": charts.bar_chart(sorted(r["ioc_counts"].items(), key=lambda x: -x[1]), "Indicators by type", 520),
            "histogram": charts.histogram(r["histogram"], "Event density")}


def _screens(paths: list[str]) -> list[dict]:
    out = []
    for p in paths or []:
        p = Path(p)
        if p.is_file() and p.stat().st_size < 20 << 20:
            mt = mimetypes.guess_type(p.name)[0] or "image/png"
            out.append({"name": p.name, "path": str(p), "data": f"data:{mt};base64," + base64.b64encode(p.read_bytes()).decode()})
    return out


def render_html(r: dict) -> str:
    env = Environment(loader=PackageLoader("dft.reporting", "templates"), autoescape=select_autoescape(["html", "j2"]))
    env.globals["defang"] = defang
    return env.get_template("report.html.j2").render(r=r, charts=_charts(r), generated=now_iso(), layer_notes=LAYER_NOTES)


def render_json(r: dict) -> str:
    data = dict(r)
    data["screenshots"] = [{"name": s["name"], "path": s["path"]} for s in r["screenshots"]]
    data["generated_at"] = now_iso()
    data["schema"] = "dft-report/1"
    return json.dumps(data, indent=2, default=str)


def render_csv_zip(r: dict) -> bytes:
    buf = io.BytesIO()

    def table(rows, cols):
        s = io.StringIO()
        w = csv.DictWriter(s, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for x in rows:
            w.writerow({k: (json.dumps(v) if isinstance(v, (dict, list)) else v) for k, v in x.items()})
        return s.getvalue()

    findings = [f for k, _ in r["layer_titles"] for f in r["layers"][k]]
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("findings.csv", table(findings, ["id", "kind", "severity", "title", "description", "module", "module_version",
                                                    "evidence_id", "analysis_id", "bookmarked", "data"]))
        z.writestr("evidence.csv", table(r["evidence"], ["id", "name", "evidence_type", "acquisition_type", "acquisition_method", "acquired_by",
                                                         "acquired_at", "size", "storage_mode", "md5", "sha1", "sha256", "sha512", "blake2b",
                                                         "manifest_sha256", "status", "last_verified_at", "last_verify_result"]))
        custody = [{"evidence_id": e["id"], **c} for e in r["evidence"] for c in e["custody"]]
        z.writestr("custody.csv", table(custody, ["evidence_id", "timestamp", "action", "actor", "details", "entry_hash"]))
        z.writestr("timeline.csv", table(r["timeline"], ["ts_utc", "ts_display", "ts_original", "ts_precision", "tz_note", "source", "artifact",
                                                         "event_type", "description", "evidence_id", "provenance"]))
        z.writestr("iocs.csv", table(r["iocs"], ["ioc_type", "value", "sightings", "evidence_count", "modules", "first_seen", "tags", "enrichment"]))
        z.writestr("analyses.csv", table(r["analyses"], ["id", "module", "module_version", "evidence_id", "status", "started_at", "finished_at",
                                                         "options", "tool_versions", "error"]))
        z.writestr("README.txt", f"DFT report bundle for case {r['case']['id']} generated {now_iso()}\n"
                                 f"Audit chain head: {r['audit']['head']}\nFindings kinds: observed / extracted / interpretation / conclusion.\n")
    return buf.getvalue()


def generate(db, case_id: str, fmt: str = "html", out_path: str | Path | None = None, **opts) -> dict:
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {FORMATS}")
    shots = opts.pop("screenshots", None)
    r = gather(db, case_id, **opts)
    r["screenshots"] = _screens(shots or [])
    ext = {"csv": "zip"}.get(fmt, fmt)
    if out_path is None:
        out_path = case_dir(case_id) / "reports" / sanitize_filename(f"{case_id}_report_{now_iso().replace(':', '')}.{ext}")
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "html":
        out_path.write_text(render_html(r), encoding="utf-8")
    elif fmt == "json":
        out_path.write_text(render_json(r), encoding="utf-8")
    elif fmt == "csv":
        out_path.write_bytes(render_csv_zip(r))
    else:
        from dft.reporting.pdf import render_pdf
        render_pdf(r, out_path, LAYER_NOTES)
    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    with db.tx() as c:
        rid = c.execute("INSERT INTO reports (case_id, created_at, format, path, sha256, generated_by) VALUES (?,?,?,?,?,?)",
                        (case_id, now_iso(), fmt, str(out_path), digest, current_actor())).lastrowid
    audit(db, "report.generated", {"report_id": rid, "format": fmt, "path": str(out_path), "sha256": digest,
                                   "audit_head_at_generation": r["audit"]["head"]}, case_id)
    return {"id": rid, "path": str(out_path), "sha256": digest, "format": fmt}


def list_reports(db, case_id: str) -> list[dict]:
    return [dict(x) for x in db.q("SELECT * FROM reports WHERE case_id=? ORDER BY id DESC", (case_id,))]


def verify_report(db, report_id: int) -> dict:
    row = db.q1("SELECT * FROM reports WHERE id=?", (report_id,))
    if not row:
        raise ValueError("unknown report")
    p = Path(row["path"])
    if not p.exists():
        return {"ok": False, "reason": "file missing", "path": str(p)}
    cur = hashlib.sha256(p.read_bytes()).hexdigest()
    return {"ok": cur == row["sha256"], "expected": row["sha256"], "actual": cur, "path": str(p)}
