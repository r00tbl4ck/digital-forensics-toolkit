"""Batch processing and saved workflows.

A workflow is a JSON definition::

    {"name": "Malware sweep",
     "description": "...",
     "steps": [
        {"action": "verify"},                                   # re-hash evidence
        {"action": "module", "module": "malware.static", "evidence_types": ["executable", "file"], "options": {}},
        {"action": "auto"},                                     # default modules per evidence type
        {"action": "report", "format": "html", "options": {"min_severity": "low"}}
     ]}

Every run is written to the audit log together with module/tool versions and
the exact settings used, so the batch can be reproduced.
"""
from __future__ import annotations

import json
import time

import dft
from dft.core.timeutil import now_iso
from dft.database.audit import audit

AUTO_MODULES = {
    "disk_image": ["disk.layout", "disk.filesystem"],
    "removable_media_image": ["disk.layout", "disk.filesystem"],
    "memory_dump": ["memory.volatility"],
    "network_capture": ["network.pcap"],
    "executable": ["malware.static", "malware.yara"],
    "document": ["document.analyze"],
    "image": ["image.analyze"],
    "windows_artifact": ["windows.artifact"],
    "log_file": ["ioc.extract"],
    "browser_db": ["browser.analyze"],
    "mobile_backup": ["mobile.analyze"],
    "file": ["file.identify"],
    "directory": ["file.scan"],
    "other": ["file.identify"],
}

PRESETS = {
    "Full triage": {"description": "Verify integrity, run the default modules for every evidence type, extract IOCs, write an HTML report.",
                    "steps": [{"action": "verify"}, {"action": "auto"}, {"action": "module", "module": "ioc.extract",
                                                                         "evidence_types": ["file", "log_file", "document"]},
                              {"action": "report", "format": "html"}]},
    "Integrity verification": {"description": "Re-hash every evidence item and compare against the registration hashes.",
                               "steps": [{"action": "verify"}]},
    "Malware sweep": {"description": "Static analysis, YARA and strings on executables; YARA over directories.",
                      "steps": [{"action": "module", "module": "malware.static", "evidence_types": ["executable"]},
                                {"action": "module", "module": "malware.yara", "evidence_types": ["executable", "file", "directory", "disk_image"]},
                                {"action": "module", "module": "ioc.extract", "evidence_types": ["executable"]}]},
    "Metadata extraction": {"description": "File identification, hashing and metadata for files, documents and images.",
                            "steps": [{"action": "module", "module": "file.scan", "evidence_types": ["directory"]},
                                      {"action": "module", "module": "file.identify", "evidence_types": ["file", "executable", "other"]},
                                      {"action": "module", "module": "document.analyze", "evidence_types": ["document"]},
                                      {"action": "module", "module": "image.analyze", "evidence_types": ["image"]}]},
    "Network captures": {"description": "Analyse every PCAP/PCAPNG and produce a JSON report.",
                         "steps": [{"action": "module", "module": "network.pcap", "evidence_types": ["network_capture"]},
                                   {"action": "report", "format": "json"}]},
}


def validate(defn: dict, registry=None) -> dict:
    from dft.plugins.registry import get_registry
    reg = registry or get_registry()
    if not isinstance(defn, dict) or not isinstance(defn.get("steps"), list) or not defn["steps"]:
        raise ValueError("workflow needs a non-empty 'steps' list")
    for i, s in enumerate(defn["steps"], 1):
        a = s.get("action")
        if a not in ("verify", "module", "auto", "report"):
            raise ValueError(f"step {i}: unknown action {a!r}")
        if a == "module":
            reg.get(s.get("module", ""))
            if not isinstance(s.get("options", {}), dict):
                raise ValueError(f"step {i}: options must be an object")
        if a == "report" and s.get("format", "html") not in ("html", "pdf", "json", "csv"):
            raise ValueError(f"step {i}: invalid report format")
    return defn


class WorkflowStore:
    def __init__(self, db):
        self.db = db

    def list(self) -> list[dict]:
        rows = [{"name": r["name"], "definition": json.loads(r["definition"]), "builtin": False, "updated_at": r["updated_at"]}
                for r in self.db.q("SELECT * FROM workflows ORDER BY name")]
        return [{"name": k, "definition": v, "builtin": True, "updated_at": ""} for k, v in PRESETS.items()] + rows

    def get(self, name: str) -> dict:
        if name in PRESETS:
            return PRESETS[name]
        r = self.db.q1("SELECT definition FROM workflows WHERE name=?", (name,))
        if not r:
            raise KeyError(f"unknown workflow {name}")
        return json.loads(r["definition"])

    def save(self, name: str, defn: dict):
        if name in PRESETS:
            raise ValueError("cannot overwrite a built-in preset; choose another name")
        validate(defn)
        now = now_iso()
        with self.db.tx() as c:
            c.execute("""INSERT INTO workflows (name, definition, created_at, updated_at) VALUES (?,?,?,?)
                         ON CONFLICT(name) DO UPDATE SET definition=excluded.definition, updated_at=excluded.updated_at""",
                      (name, json.dumps(defn), now, now))
        audit(self.db, "workflow.saved", {"name": name, "definition": defn})

    def delete(self, name: str):
        with self.db.tx() as c:
            c.execute("DELETE FROM workflows WHERE name=?", (name,))
        audit(self.db, "workflow.deleted", {"name": name})


def run_workflow(db, case_id: str, defn: dict, evidence_ids: list[str] | None = None, progress=None, cancelled=None,
                 sandbox: bool | None = None, name: str = "ad-hoc") -> dict:
    from dft.analysis.service import AnalysisService
    from dft.evidence.manager import EvidenceManager
    from dft.reporting.generator import generate

    validate(defn)
    em = EvidenceManager(db)
    svc = AnalysisService(db)
    evs = [e for e in em.list(case_id) if not evidence_ids or e["id"] in evidence_ids]
    plan = []
    for s in defn["steps"]:
        a = s["action"]
        if a == "verify":
            plan += [("verify", e, None, {}) for e in evs]
        elif a == "module":
            types = s.get("evidence_types")
            plan += [("module", e, s["module"], s.get("options", {})) for e in evs if not types or e["evidence_type"] in types]
        elif a == "auto":
            plan += [("module", e, m, {}) for e in evs for m in AUTO_MODULES.get(e["evidence_type"], [])]
        elif a == "report":
            plan.append(("report", None, s.get("format", "html"), s.get("options", {})))
    t0 = time.monotonic()
    started = now_iso()
    audit(db, "workflow.started", {"workflow": name, "definition": defn, "evidence": [e["id"] for e in evs], "steps": len(plan),
                                   "dft_version": dft.__version__}, case_id)
    log = []
    for i, (kind, ev, what, opts) in enumerate(plan):
        if cancelled and cancelled():
            log.append({"step": i + 1, "action": "cancelled"})
            break
        label = f"{kind} {what or ''} {ev['id'] if ev else ''}".strip()
        if progress:
            progress(int(i * 100 / max(len(plan), 1)), label)
        entry = {"step": i + 1, "action": kind, "target": ev["id"] if ev else None, "module": what if kind == "module" else None}
        try:
            if kind == "verify":
                res = em.verify(ev["id"])
                entry.update(status="ok" if res.get("ok") else "MISMATCH",
                             detail=res.get("reason") or ", ".join(res.get("mismatched") or []) or res.get("method") or "hashes match")
            elif kind == "module":
                aid, res = svc.run(case_id, what, ev["id"], options=opts, cancelled=cancelled, sandbox=sandbox)
                entry.update(status=res.status, analysis_id=aid, findings=len(res.findings), tool_versions=res.tool_versions,
                             detail="; ".join(res.errors[:2]))
            else:
                rep = generate(db, case_id, what, **opts)
                entry.update(status="ok", detail=rep["path"], sha256=rep["sha256"])
        except Exception as exc:
            entry.update(status="error", detail=f"{type(exc).__name__}: {exc}")
        log.append(entry)
    summary = {"workflow": name, "started": started, "finished": now_iso(), "seconds": round(time.monotonic() - t0, 1),
               "steps": log, "ok": sum(1 for x in log if x.get("status") in ("ok", "partial")),
               "failed": sum(1 for x in log if x.get("status") in ("error", "MISMATCH", "unavailable"))}
    audit(db, "workflow.finished", {k: v for k, v in summary.items() if k != "steps"} |
          {"steps": [{k: x.get(k) for k in ("step", "action", "target", "module", "status", "analysis_id")} for x in log]}, case_id)
    if progress:
        progress(100, "done")
    return summary
