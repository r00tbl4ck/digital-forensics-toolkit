"""Collects everything a forensic report needs from the case database.

The report separates four layers explicitly:
1. *Observed facts*         - findings of kind ``observed`` (directly seen in evidence / tool output)
2. *Extracted information*  - findings of kind ``extracted`` (parsed/decoded artefacts)
3. *Analytical interpretation* - findings of kind ``interpretation`` (rule-based or analyst assessments)
4. *Conclusions*            - the investigator's written conclusions plus findings of kind ``conclusion``
"""
from __future__ import annotations

import json
import platform
import sys
from collections import Counter

import dft
from dft.database.audit import verify_chain
from dft.modules.threat_intelligence.manager import IOCManager
from dft.modules.timeline.engine import Timeline

LAYERS = [("observed", "1. Directly observed facts"), ("extracted", "2. Extracted information"),
          ("interpretation", "3. Analytical interpretations"), ("conclusion", "4. Conclusions")]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

STANDARD_LIMITATIONS = [
    "Automated findings are produced by parsers and heuristics; each requires validation by a qualified examiner before being relied upon.",
    "Interpretations (layer 3) are leads, not proof. Temporal correlation does not establish causation.",
    "Hash verification demonstrates that the working copy is bit-identical to the copy registered in DFT; it cannot prove "
    "how faithfully the acquisition tool captured the original source. Logical acquisitions do not include unallocated space or slack.",
    "Timestamps are shown in UTC where the source format allows; values marked 'offset UNKNOWN' are local wall-clock times as recorded.",
    "The tamper-evident audit and custody logs detect modification of individual entries; an actor with full database write access "
    "could rebuild an entire chain. The chain head hashes printed in this report allow later comparison.",
]


def gather(db, case_id: str, *, min_severity: str = "info", bookmarked_only: bool = False, timeline_limit: int = 2000,
           include_iocs: bool = True, include_timeline: bool = True, include_custody: bool = True, display_zone: str = "UTC",
           screenshots: list[str] | None = None, title: str | None = None, author: str | None = None) -> dict:
    case = db.q1("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise ValueError(f"unknown case {case_id}")
    case = dict(case)
    evidence = [dict(e) for e in db.q("SELECT * FROM evidence WHERE case_id=? ORDER BY id", (case_id,))]
    for e in evidence:
        e["custody"] = [dict(c) for c in db.q("SELECT timestamp, action, actor, details, entry_hash FROM custody WHERE evidence_id=? ORDER BY id",
                                               (e["id"],))] if include_custody else []
        e["custody_verification"] = verify_chain(db, "custody", e["id"])
    analyses = []
    for a in db.q("""SELECT id, evidence_id, module, module_version, target, options, status, started_at, finished_at, summary,
                     tool_versions, error FROM analyses WHERE case_id=? ORDER BY id""", (case_id,)):
        a = dict(a)
        for k in ("options", "summary", "tool_versions"):
            try:
                a[k] = json.loads(a[k] or "{}")
            except Exception:
                pass
        analyses.append(a)
    thr = SEV_ORDER.get(min_severity, 4)
    fq = "SELECT f.*, a.module_version FROM findings f LEFT JOIN analyses a ON a.id=f.analysis_id WHERE f.case_id=?"
    if bookmarked_only:
        fq += " AND f.bookmarked=1"
    findings = [dict(f) for f in db.q(fq, (case_id,)) if SEV_ORDER.get(f["severity"], 4) <= thr]
    limitations = list(STANDARD_LIMITATIONS)
    for f in findings:
        try:
            f["data"] = json.loads(f["data"] or "{}")
        except Exception:
            f["data"] = {}
        if f["title"] == "Limitations" and f["description"] not in limitations:
            limitations.append(f"[{f['module']}] {f['description']}")
    findings = [f for f in findings if f["title"] not in ("Limitations", "Acquisition scope")]
    findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 4), f["id"]))
    layers = {k: [f for f in findings if f["kind"] == k] for k, _ in LAYERS}
    tools = {"DFT": dft.__version__, "Python": sys.version.split()[0], "Platform": platform.platform()}
    for a in analyses:
        for k, v in (a.get("tool_versions") or {}).items():
            tools.setdefault(k, str(v))
    tl = Timeline(db)
    timeline = tl.query(case_id, display_zone=display_zone, limit=timeline_limit) if include_timeline else []
    hist = tl.histogram(case_id) if include_timeline else []
    iocs = IOCManager(db).list(case_id) if include_iocs else []
    audit_head = db.q1("SELECT entry_hash, COUNT(*) OVER () AS n FROM audit_log WHERE case_id=? ORDER BY id DESC LIMIT 1", (case_id,))
    notes = [dict(n) for n in db.q("SELECT * FROM case_notes WHERE case_id=? ORDER BY id", (case_id,))]
    methodology = _methodology(evidence, analyses)
    return {
        "title": title or f"Digital Forensic Examination Report - {case['name']}",
        "author": author or case.get("investigator") or "",
        "case": case, "evidence": evidence, "analyses": analyses, "layers": layers, "layer_titles": LAYERS,
        "severity_counts": dict(Counter(f["severity"] for f in findings)), "module_counts": dict(Counter(f["module"] for f in findings)),
        "timeline": timeline, "timeline_total": tl.facets(case_id)["range"]["count"] if include_timeline else 0, "histogram": hist,
        "iocs": iocs, "ioc_counts": dict(Counter(i["ioc_type"] for i in iocs)), "tools": tools, "limitations": limitations,
        "methodology": methodology, "notes": notes, "screenshots": screenshots or [],
        "audit": {"head": audit_head["entry_hash"] if audit_head else None, "entries": audit_head["n"] if audit_head else 0,
                  "verification": verify_chain(db, "audit_log", case_id)},
        "filters": {"min_severity": min_severity, "bookmarked_only": bookmarked_only, "display_zone": display_zone,
                    "timeline_limit": timeline_limit},
    }


def _methodology(evidence, analyses) -> list[str]:
    steps = []
    if evidence:
        modes = Counter(e["storage_mode"] for e in evidence)
        steps.append(f"{len(evidence)} evidence item(s) were registered. Each was hashed (MD5, SHA-1, SHA-256, SHA-512, BLAKE2b) at "
                     f"registration; {modes.get('copy', 0)} were copied into the case store and set read-only after hash verification, "
                     f"{modes.get('reference', 0)} were referenced in place (opened read-only only).")
        acq = Counter(e["acquisition_type"] for e in evidence)
        steps.append("Acquisition types: " + ", ".join(f"{k} x{v}" for k, v in acq.items()) + ".")
    mods = Counter(a["module"] for a in analyses)
    if mods:
        steps.append("Analysis modules executed (in a resource-limited sandbox process where enabled): " +
                     ", ".join(f"{k} ({v} run{'s' if v > 1 else ''})" for k, v in mods.items()) + ".")
    unavailable = [a for a in analyses if a["status"] in ("unavailable", "error")]
    if unavailable:
        steps.append(f"{len(unavailable)} analysis run(s) did not complete (missing dependencies or errors) and contributed no findings; "
                     "see the analysis log.")
    steps.append("All findings were classified as observed facts, extracted information, analytical interpretations or conclusions. "
                 "Every action was recorded in the hash-chained audit log.")
    return steps
