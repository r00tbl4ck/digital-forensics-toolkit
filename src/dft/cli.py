"""Command-line interface: ``dft <command> ...`` (``dft --help`` for the list)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import dft


def _print_table(rows: list[dict], cols: list[str], maxw: int = 60):
    if not rows:
        print("(none)")
        return
    vals = [[str(r.get(c, "") if r.get(c) is not None else "")[:maxw].replace("\n", " ") for c in cols] for r in rows]
    w = [max(len(c), *(len(v[i]) for v in vals)) for i, c in enumerate(cols)]
    print("  ".join(c.upper().ljust(w[i]) for i, c in enumerate(cols)))
    print("  ".join("-" * x for x in w))
    for v in vals:
        print("  ".join(v[i].ljust(w[i]) for i in range(len(cols))))


def _opts(pairs: list[str] | None) -> dict:
    out = {}
    for p in pairs or []:
        if "=" not in p:
            raise SystemExit(f"--opt expects key=value, got {p!r}")
        k, v = p.split("=", 1)
        try:
            out[k] = json.loads(v)
        except json.JSONDecodeError:
            out[k] = v
    return out


def _progress(quiet):
    if quiet or not sys.stderr.isatty():
        return None

    def cb(pct, msg=""):
        sys.stderr.write(f"\r[{pct:3d}%] {msg[:70]:<70}")
        sys.stderr.flush()
        if pct >= 100:
            sys.stderr.write("\n")
    return cb


def _db():
    from dft.core.app import get_db
    return get_db()


# ---------------------------------------------------------------- commands
def cmd_info(a):
    from dft.core.config import data_home, database_path
    from dft.plugins.registry import get_registry
    from dft.core.sandbox import sandbox_supported
    reg = get_registry()
    print(f"Digital Forensics Toolkit {dft.__version__}")
    print(f"Python      {sys.version.split()[0]} ({sys.executable})")
    print(f"Data home   {data_home()}")
    print(f"Database    {database_path()}")
    print(f"Sandbox     {'supported' if sandbox_supported() else 'limited (no rlimits on this platform)'}")
    try:
        from dft.native import accel
        print(f"Native lib  {'loaded: ' + accel.library_path() if accel.available() else 'not built (pure-Python fallback in use)'}")
    except Exception:
        print("Native lib  not available")
    print(f"Modules     {len(reg.modules)} loaded" + (f", {len(reg.load_errors)} load errors" if reg.load_errors else ""))
    rows = []
    for m in sorted(reg.modules.values(), key=lambda m: m.name):
        for d in m.dependency_status():
            rows.append({"module": m.name, "dependency": d["name"], "ok": "yes" if d["ok"] else "MISSING",
                         "version/hint": d.get("version") if d["ok"] else d.get("install", "")})
    print()
    _print_table(rows, ["module", "dependency", "ok", "version/hint"], 70)
    for e in reg.load_errors:
        print(f"load error: {e['source']}: {e['error']}")


def cmd_case(a):
    from dft.core.cases import CaseManager
    cm = CaseManager(_db())
    if a.sub == "create":
        c = cm.create(a.name, a.description or "", a.investigator or "", a.organization or "", a.priority, a.tags or "")
        print(c["id"])
    elif a.sub == "list":
        _print_table(cm.list(a.status, a.search), ["id", "name", "status", "priority", "investigator", "updated_at"])
    elif a.sub == "show":
        c = cm.require(a.case)
        print(json.dumps({**c, "stats": cm.stats(a.case), "notes": cm.notes(a.case)}, indent=2, default=str))
    elif a.sub == "update":
        fields = {k: v for k, v in (("name", a.name), ("description", a.description), ("investigator", a.investigator),
                                    ("organization", a.organization), ("priority", a.priority), ("tags", a.tags),
                                    ("conclusions", a.conclusions), ("status", a.status)) if v is not None}
        print(json.dumps(cm.update(a.case, **fields), indent=2, default=str))
    elif a.sub == "archive":
        cm.archive(a.case)
        print(f"{a.case} archived")
    elif a.sub == "reopen":
        cm.reopen(a.case)
        print(f"{a.case} reopened")
    elif a.sub == "note":
        cm.add_note(a.case, a.text, a.author or "")
        print("note added")
    elif a.sub == "history":
        _print_table(cm.history(a.case), ["timestamp", "actor", "action", "details"], 90)
    elif a.sub == "export":
        print(cm.export_case(a.case, a.dest, a.include_evidence))
    elif a.sub == "import":
        print(cm.import_case(a.src))


def cmd_evidence(a):
    from dft.evidence.manager import EvidenceManager
    em = EvidenceManager(_db())
    if a.sub == "add":
        ev = em.register(a.case, a.path, name=a.name or "", description=a.description or "", evidence_type=a.type,
                         acquisition_type=a.acquisition, acquisition_method=a.method or "", acquired_by=a.acquired_by or "",
                         acquired_at=a.acquired_at or "", source_timezone=a.timezone or "", storage_mode=a.storage,
                         progress=_progress(a.quiet))
        print(json.dumps({k: ev[k] for k in ("id", "name", "evidence_type", "storage_mode", "storage_path", "sha256", "manifest_sha256")},
                         indent=2))
    elif a.sub == "list":
        _print_table(em.list(a.case), ["id", "name", "evidence_type", "size", "storage_mode", "status", "sha256"], 66)
    elif a.sub == "show":
        print(json.dumps(em.require(a.evidence), indent=2, default=str))
    elif a.sub == "verify":
        targets = [a.evidence] if a.evidence.count("-EV") else [e["id"] for e in em.list(a.evidence)]
        bad = 0
        for t in targets:
            r = em.verify(t, progress=_progress(a.quiet))
            bad += not r["ok"]
            print(f"{t}: {'PASS' if r['ok'] else 'FAIL'} {r.get('mismatched') or r.get('reason') or ''}")
        return 1 if bad else 0
    elif a.sub == "custody":
        _print_table(em.custody_chain(a.evidence), ["timestamp", "action", "actor", "details"], 90)
    elif a.sub == "transfer":
        em.transfer(a.evidence, a.from_person, a.to_person, a.reason, a.location or "")
        print("transfer recorded")


def cmd_modules(a):
    from dft.plugins.registry import get_registry
    reg = get_registry()
    if a.name:
        m = reg.get(a.name)
        print(json.dumps(m.describe(), indent=2, default=str))
        return
    _print_table([{"name": m.name, "category": m.category, "version": m.version, "available": "yes" if m.available() else "deps missing",
                   "inputs": ",".join(m.input_types), "source": reg.sources.get(m.name)} for m in sorted(reg.modules.values(), key=lambda m: m.name)],
                 ["name", "category", "version", "available", "inputs", "source"])


def cmd_analyze(a):
    from dft.analysis.service import AnalysisService
    db = _db()
    aid, r = AnalysisService(db).run(a.case, a.module, a.evidence, a.target, _opts(a.opt), progress=_progress(a.quiet),
                                     sandbox=False if a.no_sandbox else None)
    print(f"analysis #{aid}: {r.status}  findings={len(r.findings)} events={len(r.events)} iocs={len(r.iocs)}")
    for f in r.findings:
        print(f"  [{f.severity:8}] ({f.kind}) {f.title}: {f.description[:140]}")
    for e in r.errors:
        print(f"  ERROR: {e}")
    for w in r.warnings[:20]:
        print(f"  warning: {w}")


def cmd_quick(a):
    """Run a module directly on a path without a case (results are not stored)."""
    from dft.plugins.base import AnalysisContext
    from dft.plugins.registry import get_registry
    import tempfile
    mod = get_registry().get(a.module)
    with tempfile.TemporaryDirectory(prefix="dft-quick-") as wd:
        r = mod.execute(AnalysisContext(a.path, _opts(a.opt), wd, progress=_progress(a.quiet)))
        if a.json:
            print(json.dumps(r.to_dict(), indent=2, default=str))
            return
        print(f"{a.module}: {r.status}  summary={json.dumps(r.summary, default=str)[:300]}")
        for f in r.findings:
            print(f"  [{f.severity:8}] ({f.kind}) {f.title}: {f.description[:160]}")
        for t in r.tables:
            print(f"  table {t.name}: {t.total_rows} rows")
        for e in r.errors:
            print(f"  ERROR: {e}")


def cmd_findings(a):
    from dft.analysis.service import AnalysisService
    rows = AnalysisService(_db()).findings(a.case, a.kind, a.min_severity)
    _print_table(rows, ["id", "severity", "kind", "module", "evidence_id", "title"], 70)


def cmd_timeline(a):
    from dft.modules.timeline.engine import Timeline
    tl = Timeline(_db())
    f = dict(start=a.start, end=a.end, sources=a.source, text=a.grep, display_zone=a.tz)
    if a.export:
        data = tl.export(a.case, a.export, **f)
        if a.out:
            Path(a.out).write_text(data)
            print(a.out)
        else:
            print(data)
        return
    if a.correlate:
        for c in tl.correlate(a.case, a.correlate):
            print(f"{c['start']} .. {c['end']}  {c['count']} events  sources={','.join(c['sources'])}")
        return
    _print_table(tl.query(a.case, limit=a.limit, **f), ["ts_display", "ts_precision", "source", "event_type", "description"], 80)


def cmd_ioc(a):
    from dft.modules.threat_intelligence.manager import IOCManager
    db = _db()
    im = IOCManager(db)
    if a.sub == "list":
        _print_table(im.list(a.case, a.type, a.search), ["ioc_type", "value", "sightings", "evidence_count", "modules"], 70)
    elif a.sub == "export":
        data = im.export(a.case, a.format)
        Path(a.out).write_text(data) if a.out else print(data)
    elif a.sub == "add":
        im.add_manual(a.case, a.type, a.value, a.context or "manually added")
        print("added")
    elif a.sub == "correlate":
        _print_table(im.correlate(a.case), ["ioc_type", "value", "n", "evidence", "cases", "modules"], 70)
    elif a.sub == "enrich":
        from dft.core.app import settings
        from dft.modules.threat_intelligence import enrich as E
        st = settings(db)
        provs = [p for p in (a.provider or E.configured(st)) if p in E.configured(st)]
        if not provs:
            print("no threat-intelligence provider has an API key configured (dft settings set ti_virustotal_api_key ...)", file=sys.stderr)
            return 2
        iocs = im.list(a.case, a.type)
        plan = E.plan(iocs, provs)[: a.limit]
        if not plan:
            print("nothing eligible to send")
            return
        print("The following IOC values (no files, no case data) would be sent to third parties:")
        for p in plan:
            print(f"  {p['provider']:10} {p['host']:22} {p['ioc_type']:7} {p['value']}")
        if not a.yes:
            if input("Send these values? Type YES to approve: ").strip() != "YES":
                print("aborted - nothing was sent")
                return
        res = E.enrich(db, a.case, plan, st, approved=True, delay=a.delay)
        for r in res:
            print(f"  {r['provider']:10} {r['value']:40} {'ok' if r.get('ok') else r.get('error')}  {json.dumps(r.get('summary', {}))[:120]}")


def cmd_search(a):
    from dft.search.engine import SearchEngine
    rows = SearchEngine(_db()).search(a.query, a.case, kinds=a.kind, limit=a.limit)
    _print_table(rows, ["case_id", "evidence_id", "kind", "title", "snippet"], 70)


def cmd_report(a):
    from dft.reporting.generator import generate
    r = generate(_db(), a.case, a.format, a.out, min_severity=a.min_severity, bookmarked_only=a.bookmarked,
                 display_zone=a.tz, timeline_limit=a.timeline_limit, screenshots=a.screenshot, title=a.title)
    print(f"{r['path']}\nsha256 {r['sha256']}")


def cmd_workflow(a):
    from dft.automation.workflows import WorkflowStore, run_workflow
    db = _db()
    ws = WorkflowStore(db)
    if a.sub == "list":
        _print_table([{"name": w["name"], "builtin": w["builtin"], "steps": len(w["definition"]["steps"]),
                       "description": w["definition"].get("description", "")} for w in ws.list()], ["name", "builtin", "steps", "description"], 90)
    elif a.sub == "show":
        print(json.dumps(ws.get(a.name), indent=2))
    elif a.sub == "save":
        ws.save(a.name, json.loads(Path(a.file).read_text()))
        print("saved")
    elif a.sub == "delete":
        ws.delete(a.name)
        print("deleted")
    elif a.sub == "run":
        defn = json.loads(Path(a.file).read_text()) if a.file else ws.get(a.name)
        s = run_workflow(db, a.case, defn, a.evidence, progress=_progress(a.quiet), name=a.name or a.file)
        _print_table(s["steps"], ["step", "action", "target", "module", "status", "detail"], 70)
        print(f"{s['ok']} ok, {s['failed']} failed in {s['seconds']}s")
        return 1 if s["failed"] else 0


def cmd_hash(a):
    from dft.core.hashing import hash_directory, hash_file
    for p in a.paths:
        p = Path(p)
        if p.is_dir():
            m = hash_directory(p)
            print(f"{p}: manifest_sha256={m['manifest_sha256']} files={m['file_count']}")
        else:
            for k, v in hash_file(p, a.algorithm or ("md5", "sha1", "sha256", "sha512", "blake2b")).items():
                print(f"{k.upper():8} {v}  {p}")


def cmd_acquire(a):
    from dft.acquisition.imaging import acquire_image
    r = acquire_image(a.source, a.dest, examiner=a.examiner or "", notes=a.notes or "", progress=_progress(a.quiet))
    print(json.dumps(r, indent=2, default=str))


def cmd_db(a):
    db = _db()
    if a.sub == "backup":
        print(db.backup(a.dest))
    elif a.sub == "restore":
        db.restore(a.src)
        print("restored")
    elif a.sub == "check":
        r = db.integrity_check()
        print(json.dumps({k: v for k, v in r.items() if k not in ("audit_chain", "custody_chain")} |
                         {"audit_chain_ok": r["audit_chain"]["ok"], "custody_chain_ok": r["custody_chain"]["ok"]}, indent=2))
        return 0 if r["ok"] else 1


def cmd_settings(a):
    from dft.core.app import settings
    db = _db()
    if a.sub == "list":
        for k, v in sorted(settings(db).items()):
            if "api_key" in k and v:
                v = "********"
            print(f"{k} = {json.dumps(v)}")
    elif a.sub == "set":
        try:
            v = json.loads(a.value)
        except json.JSONDecodeError:
            v = a.value
        db.set_setting(a.key, v)
        from dft.database.audit import audit
        audit(db, "settings.changed", {"key": a.key, "value": "********" if "api_key" in a.key else v})
        print("ok")


def cmd_samples(a):
    from dft.utils.sample_data import generate
    p = generate(Path(a.dest))
    print(f"{len(p)} synthetic samples written to {a.dest}")


def cmd_demo(a):
    from dft.utils.demo_case import build
    from dft.core.config import data_home
    samples = Path(a.samples) if a.samples else data_home() / "sample_data"
    cid = build(_db(), samples, progress=_progress(a.quiet))
    print(cid)


def cmd_gui(a):
    from dft.gui.app import main as gui_main
    return gui_main()


def build_parser() -> argparse.ArgumentParser:
    P = argparse.ArgumentParser(prog="dft", description="Digital Forensics Toolkit - forensic workstation CLI")
    P.add_argument("--version", action="version", version=f"dft {dft.__version__}")
    P.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    P.add_argument("-v", "--verbose", action="store_true", help="log to stderr")
    S = P.add_subparsers(dest="cmd", required=True)

    S.add_parser("info", help="paths, modules and dependency status").set_defaults(fn=cmd_info)

    c = S.add_parser("case", help="investigation management").add_subparsers(dest="sub", required=True)
    x = c.add_parser("create")
    x.add_argument("name"); x.add_argument("--description"); x.add_argument("--investigator"); x.add_argument("--organization")
    x.add_argument("--priority", default="normal", choices=["low", "normal", "high", "critical"]); x.add_argument("--tags")
    x = c.add_parser("list"); x.add_argument("--status"); x.add_argument("--search")
    for n in ("show", "archive", "reopen", "history"):
        c.add_parser(n).add_argument("case")
    x = c.add_parser("update"); x.add_argument("case")
    for f in ("name", "description", "investigator", "organization", "priority", "tags", "conclusions", "status"):
        x.add_argument(f"--{f}")
    x = c.add_parser("note"); x.add_argument("case"); x.add_argument("text"); x.add_argument("--author")
    x = c.add_parser("export"); x.add_argument("case"); x.add_argument("dest"); x.add_argument("--include-evidence", action="store_true")
    x = c.add_parser("import"); x.add_argument("src")
    for p in c.choices.values():
        p.set_defaults(fn=cmd_case)

    e = S.add_parser("evidence", help="evidence management").add_subparsers(dest="sub", required=True)
    x = e.add_parser("add"); x.add_argument("case"); x.add_argument("path"); x.add_argument("--name"); x.add_argument("--description")
    x.add_argument("--type"); x.add_argument("--acquisition"); x.add_argument("--method"); x.add_argument("--acquired-by")
    x.add_argument("--acquired-at"); x.add_argument("--timezone", help="source timezone of local timestamps (IANA name)")
    x.add_argument("--storage", choices=["copy", "reference"])
    e.add_parser("list").add_argument("case")
    for n in ("show", "custody"):
        e.add_parser(n).add_argument("evidence")
    e.add_parser("verify", help="verify one evidence item or every item of a case").add_argument("evidence")
    x = e.add_parser("transfer"); x.add_argument("evidence"); x.add_argument("from_person"); x.add_argument("to_person")
    x.add_argument("reason"); x.add_argument("--location")
    for p in e.choices.values():
        p.set_defaults(fn=cmd_evidence)

    x = S.add_parser("modules", help="list modules / describe one"); x.add_argument("name", nargs="?"); x.set_defaults(fn=cmd_modules)

    x = S.add_parser("analyze", help="run a module on case evidence and store the results")
    x.add_argument("case"); x.add_argument("module"); x.add_argument("--evidence"); x.add_argument("--target")
    x.add_argument("--opt", action="append", metavar="KEY=VALUE"); x.add_argument("--no-sandbox", action="store_true")
    x.set_defaults(fn=cmd_analyze)

    x = S.add_parser("quick", help="run a module on a path without a case (nothing stored)")
    x.add_argument("module"); x.add_argument("path"); x.add_argument("--opt", action="append", metavar="KEY=VALUE")
    x.add_argument("--json", action="store_true"); x.set_defaults(fn=cmd_quick)

    x = S.add_parser("findings"); x.add_argument("case"); x.add_argument("--kind", choices=["observed", "extracted", "interpretation", "conclusion"])
    x.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"]); x.set_defaults(fn=cmd_findings)

    x = S.add_parser("timeline", help="query / export / correlate the unified timeline")
    x.add_argument("case"); x.add_argument("--start"); x.add_argument("--end"); x.add_argument("--source", action="append")
    x.add_argument("--grep"); x.add_argument("--tz", default="UTC"); x.add_argument("--limit", type=int, default=500)
    x.add_argument("--export", choices=["csv", "json"]); x.add_argument("--out"); x.add_argument("--correlate", type=int, metavar="SECONDS")
    x.set_defaults(fn=cmd_timeline)

    i = S.add_parser("ioc", help="indicators of compromise").add_subparsers(dest="sub", required=True)
    x = i.add_parser("list"); x.add_argument("case", nargs="?"); x.add_argument("--type"); x.add_argument("--search")
    x = i.add_parser("export"); x.add_argument("case"); x.add_argument("--format", default="csv", choices=["csv", "json", "stix"]); x.add_argument("--out")
    x = i.add_parser("add"); x.add_argument("case"); x.add_argument("type"); x.add_argument("value"); x.add_argument("--context")
    x = i.add_parser("correlate", help="IOCs seen in more than one case/evidence item"); x.add_argument("case", nargs="?")
    x = i.add_parser("enrich", help="OPTIONAL online enrichment (asks for approval)")
    x.add_argument("case"); x.add_argument("--provider", action="append", choices=["virustotal", "abuseipdb", "otx"]); x.add_argument("--type")
    x.add_argument("--limit", type=int, default=50); x.add_argument("--delay", type=float, default=15.0, help="seconds between requests")
    x.add_argument("--yes", action="store_true", help="approve without the interactive prompt")
    for p in i.choices.values():
        p.set_defaults(fn=cmd_ioc)

    x = S.add_parser("search", help="full-text search"); x.add_argument("query"); x.add_argument("--case")
    x.add_argument("--kind", action="append"); x.add_argument("--limit", type=int, default=100); x.set_defaults(fn=cmd_search)

    x = S.add_parser("report", help="generate a report"); x.add_argument("case")
    x.add_argument("--format", default="html", choices=["html", "pdf", "json", "csv"]); x.add_argument("--out")
    x.add_argument("--min-severity", default="info"); x.add_argument("--bookmarked", action="store_true"); x.add_argument("--tz", default="UTC")
    x.add_argument("--timeline-limit", type=int, default=2000); x.add_argument("--screenshot", action="append"); x.add_argument("--title")
    x.set_defaults(fn=cmd_report)

    w = S.add_parser("workflow", help="batch processing").add_subparsers(dest="sub", required=True)
    w.add_parser("list")
    w.add_parser("show").add_argument("name")
    x = w.add_parser("save"); x.add_argument("name"); x.add_argument("file")
    w.add_parser("delete").add_argument("name")
    x = w.add_parser("run"); x.add_argument("case"); x.add_argument("name", nargs="?"); x.add_argument("--file")
    x.add_argument("--evidence", action="append")
    for p in w.choices.values():
        p.set_defaults(fn=cmd_workflow)

    x = S.add_parser("hash", help="hash files / directories"); x.add_argument("paths", nargs="+")
    x.add_argument("--algorithm", action="append", choices=["md5", "sha1", "sha256", "sha512", "blake2b"]); x.set_defaults(fn=cmd_hash)
    x = S.add_parser("acquire", help="bit-for-bit image of a device or file"); x.add_argument("source"); x.add_argument("dest")
    x.add_argument("--examiner"); x.add_argument("--notes"); x.set_defaults(fn=cmd_acquire)

    d = S.add_parser("db", help="database maintenance").add_subparsers(dest="sub", required=True)
    d.add_parser("backup").add_argument("dest"); d.add_parser("restore").add_argument("src"); d.add_parser("check")
    for p in d.choices.values():
        p.set_defaults(fn=cmd_db)
    s = S.add_parser("settings").add_subparsers(dest="sub", required=True)
    s.add_parser("list"); x = s.add_parser("set"); x.add_argument("key"); x.add_argument("value")
    for p in s.choices.values():
        p.set_defaults(fn=cmd_settings)

    x = S.add_parser("samples", help="write the synthetic sample evidence set"); x.add_argument("dest"); x.set_defaults(fn=cmd_samples)
    x = S.add_parser("demo", help="create a fully analysed demo case from synthetic data"); x.add_argument("--samples"); x.set_defaults(fn=cmd_demo)
    S.add_parser("gui", help="start the desktop workstation").set_defaults(fn=cmd_gui)
    return P


def main(argv: list[str] | None = None) -> int:
    from dft.core.app import setup_logging
    a = build_parser().parse_args(argv)
    setup_logging(a.verbose)
    for sp in ("quiet",):
        if not hasattr(a, sp):
            setattr(a, sp, False)
    try:
        rv = a.fn(a)
        return rv or 0
    except (KeyboardInterrupt, BrokenPipeError):
        return 130
    except Exception as exc:
        from dft.core.errors import DFTError
        if isinstance(exc, (DFTError, KeyError, ValueError, FileNotFoundError, PermissionError)) and not a.verbose:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        raise


if __name__ == "__main__":
    sys.exit(main())
