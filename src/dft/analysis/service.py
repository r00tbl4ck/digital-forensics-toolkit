"""Runs forensic modules and persists their results into the case."""
from __future__ import annotations

import hashlib
import json
import logging
import zlib
from pathlib import Path

from dft.core.cases import case_dir
from dft.core.errors import AnalysisCancelled, ValidationError
from dft.core.timeutil import now_iso
from dft.database.audit import audit, custody
from dft.models.result import ModuleResult
from dft.plugins.base import AnalysisContext
from dft.plugins.registry import get_registry
from dft.search.engine import SearchEngine

log = logging.getLogger(__name__)


def load_result(db, analysis_id: int) -> ModuleResult | None:
    r = db.q1("SELECT result, result_sha256 FROM analyses WHERE id=?", (analysis_id,))
    if not r or r["result"] is None:
        return None
    raw = zlib.decompress(r["result"])
    if r["result_sha256"] and hashlib.sha256(raw).hexdigest() != r["result_sha256"]:
        raise ValidationError(f"stored result for analysis {analysis_id} failed its integrity check")
    return ModuleResult.from_dict(json.loads(raw))


class AnalysisService:
    def __init__(self, db, registry=None):
        self.db = db
        self.registry = registry or get_registry(db.get_setting("plugin_dirs") or [])

    def run(self, case_id: str, module_name: str, evidence_id: str | None = None, target: str | Path | None = None,
            options: dict | None = None, progress=None, cancelled=None, sandbox: bool | None = None) -> tuple[int, ModuleResult]:
        case = self.db.q1("SELECT * FROM cases WHERE id=?", (case_id,))
        if not case:
            raise ValidationError(f"unknown case {case_id}")
        if case["status"] == "archived":
            raise ValidationError("case is archived; reopen it to run analyses")
        mod = self.registry.get(module_name)
        evidence = {}
        if evidence_id:
            ev = self.db.q1("SELECT * FROM evidence WHERE id=? AND case_id=?", (evidence_id, case_id))
            if not ev:
                raise ValidationError(f"evidence {evidence_id} not in case {case_id}")
            evidence = dict(ev)
            base = Path(ev["storage_path"])
            if target:
                t = Path(target).resolve()
                if t != base.resolve() and base.resolve() not in t.parents:
                    raise ValidationError("target must be the evidence item or a path inside it")
                target = t
            else:
                target = base
        elif target is None:
            raise ValidationError("either evidence_id or target is required")
        target = Path(target)
        if not target.exists() and "any" not in mod.input_types:
            raise ValidationError(f"target not found: {target}")
        settings = self.db.all_settings()
        work = case_dir(case_id) / "work" / f"{module_name}-{now_iso()[:19].replace(':', '')}"
        options = dict(options or {})
        started = now_iso()
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO analyses(case_id,evidence_id,module,module_version,target,options,status,started_at)"
                            " VALUES (?,?,?,?,?,?, 'running', ?)",
                            (case_id, evidence_id, module_name, mod.version, str(target), json.dumps(options, default=str), started))
            aid = cur.lastrowid
        if evidence_id:
            custody(self.db, evidence_id, case_id, "accessed", {"purpose": f"analysis:{module_name}", "analysis_id": aid,
                                                                "access": "read-only"})
        audit(self.db, "analysis_started", {"analysis_id": aid, "module": module_name, "target": str(target), "options": options},
              case_id, evidence_id)
        use_sandbox = mod.sandbox and (settings.get("sandbox_parsers", True) if sandbox is None else sandbox)
        from dft.core.sandbox import run_sandboxed, sandbox_supported
        try:
            if not mod.available():
                missing = [d for d in mod.dependency_status() if not d["ok"] and d["required"]]
                result = mod.new_result(AnalysisContext(target, options, work, evidence, settings=settings))
                result.status = "unavailable"
                result.errors.append("missing required dependencies: " + "; ".join(f"{d['name']} ({d.get('install','')})" for d in missing))
            elif use_sandbox and sandbox_supported():
                d = run_sandboxed(("dft.plugins.registry", "run_module_in_child"),
                                  (module_name, str(target), options, str(work), evidence, settings,
                                   [str(p) for p in (settings.get("plugin_dirs") or [])]),
                                  progress=progress, cancelled=cancelled,
                                  mem_mb=int(settings.get("sandbox_memory_limit_mb", 8192)),
                                  cpu_s=int(settings.get("sandbox_cpu_seconds", 7200)),
                                  allow_network=mod.needs_network)
                result = ModuleResult.from_dict(d)
                result.tool_versions["sandbox"] = "subprocess+rlimits+no-network"
            else:
                ctx = AnalysisContext(target, options, work, evidence, progress, cancelled, settings)
                result = mod.run(ctx).finish()
        except AnalysisCancelled:
            self._fail(aid, "cancelled", "cancelled by user", case_id, evidence_id)
            raise
        except Exception as exc:
            log.exception("module %s failed", module_name)
            self._fail(aid, "error", f"{type(exc).__name__}: {exc}", case_id, evidence_id)
            result = ModuleResult(module_name, mod.version, str(target), status="error", errors=[f"{type(exc).__name__}: {exc}"],
                                  options=options, tool_versions=mod.tool_versions(), started_at=started).finish()
            return aid, result
        if result.finished_at is None:
            result.finish()
        self.persist(aid, case_id, evidence_id, result)
        return aid, result

    def _fail(self, aid, status, msg, case_id, evidence_id):
        with self.db.tx() as c:
            c.execute("UPDATE analyses SET status=?, error=?, finished_at=? WHERE id=?", (status, msg, now_iso(), aid))
        audit(self.db, f"analysis_{status}", {"analysis_id": aid, "error": msg}, case_id, evidence_id)

    def persist(self, aid: int, case_id: str, evidence_id: str | None, result: ModuleResult):
        raw = json.dumps(result.to_dict(), default=str).encode()
        digest = hashlib.sha256(raw).hexdigest()
        # artifacts produced by the module get hashed for provenance
        for a in result.artifacts:
            p = Path(a.get("path", ""))
            if p.is_file() and "sha256" not in a:
                from dft.core.hashing import hash_file
                a["sha256"] = hash_file(p, ["sha256"])["sha256"]
        with self.db.tx() as c:
            c.execute("UPDATE analyses SET status=?, finished_at=?, summary=?, result=?, result_sha256=?, tool_versions=?, error=? WHERE id=?",
                      (result.status, result.finished_at, json.dumps(result.summary, default=str), zlib.compress(raw, 6), digest,
                       json.dumps(result.tool_versions), "\n".join(result.errors)[:20000], aid))
            c.executemany("INSERT INTO findings(analysis_id,case_id,evidence_id,module,title,description,severity,kind,data) VALUES (?,?,?,?,?,?,?,?,?)",
                          [(aid, case_id, evidence_id, result.module, f.title, f.description, f.severity, f.kind,
                            json.dumps(f.data, default=str)) for f in result.findings])
            c.executemany("INSERT INTO timeline_events(case_id,evidence_id,analysis_id,ts_utc,ts_original,ts_precision,tz_note,source,artifact,event_type,description,provenance,data)"
                          " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          [(case_id, evidence_id, aid, e.ts_utc, e.ts_original, e.ts_precision, e.tz_note, e.source, e.artifact,
                            e.event_type, e.description, e.provenance, json.dumps(e.data, default=str)) for e in result.events])
            now = now_iso()
            for i in result.iocs:
                c.execute("INSERT INTO iocs(case_id,ioc_type,value,first_seen) VALUES (?,?,?,?) ON CONFLICT(case_id,ioc_type,value) DO NOTHING",
                          (case_id, i.ioc_type, i.value, now))
                iid = c.execute("SELECT id FROM iocs WHERE case_id=? AND ioc_type=? AND value=?", (case_id, i.ioc_type, i.value)).fetchone()[0]
                c.execute("INSERT INTO ioc_sightings(ioc_id,evidence_id,analysis_id,module,context) VALUES (?,?,?,?,?)",
                          (iid, evidence_id, aid, result.module, i.context))
            SearchEngine(self.db).index_result(c, case_id, evidence_id, aid, result)
        if result.iocs:
            from dft.modules.threat_intelligence.manager import IOCManager
            IOCManager(self.db).build_relations(case_id, aid, result)
        audit(self.db, "analysis_finished", {"analysis_id": aid, "module": result.module, "status": result.status,
                                             "findings": len(result.findings), "events": len(result.events),
                                             "iocs": len(result.iocs), "result_sha256": digest}, case_id, evidence_id)

    # -- queries -----------------------------------------------------------
    def list(self, case_id: str, evidence_id: str | None = None, module: str | None = None) -> list[dict]:
        sql, p = "SELECT id,case_id,evidence_id,module,module_version,target,options,status,started_at,finished_at,summary,error FROM analyses WHERE case_id=?", [case_id]
        if evidence_id:
            sql += " AND evidence_id=?"
            p.append(evidence_id)
        if module:
            sql += " AND module=?"
            p.append(module)
        return [dict(r) for r in self.db.q(sql + " ORDER BY id DESC", p)]

    def get_result(self, analysis_id: int) -> ModuleResult | None:
        return load_result(self.db, analysis_id)

    def findings(self, case_id: str, kind: str | None = None, min_severity: str | None = None) -> list[dict]:
        sev = ["info", "low", "medium", "high", "critical"]
        sql, p = "SELECT * FROM findings WHERE case_id=?", [case_id]
        if kind:
            sql += " AND kind=?"
            p.append(kind)
        if min_severity:
            sql += f" AND severity IN ({','.join('?' * len(sev[sev.index(min_severity):]))})"
            p += sev[sev.index(min_severity):]
        return [dict(r) for r in self.db.q(sql + " ORDER BY id", p)]
