"""Analysis service, sandbox, plugins, timeline, search, reports, workflows and CLI."""
import json
import zipfile
from pathlib import Path

import pytest

from dft.analysis.service import AnalysisService, load_result
from dft.evidence.manager import EvidenceManager


@pytest.fixture
def analysed(db, case, samples):
    em, an = EvidenceManager(db), AnalysisService(db)
    pcap = em.register(case["id"], samples / "network/incident.pcap")
    lin = em.register(case["id"], samples / "linux/rootfs")
    browser = em.register(case["id"], samples / "browser/chrome/Default", evidence_type="browser_db")
    for ev, mod in ((pcap, "network.pcap"), (lin, "linux.triage"), (browser, "browser.analyze")):
        aid, res = an.run(case["id"], mod, ev["id"], sandbox=False)
        assert res.status == "ok", res.errors
    return case["id"]


def test_sandboxed_run_persists_and_logs_custody(db, case, samples):
    ev = EvidenceManager(db).register(case["id"], samples / "malware/invoice_dropper.exe")
    aid, res = AnalysisService(db).run(case["id"], "malware.static", ev["id"], sandbox=True)
    assert res.status == "ok" and res.tool_versions.get("sandbox")
    stored = load_result(db, aid)
    assert stored.summary["sha256"] == res.summary["sha256"]
    assert db.q1("SELECT COUNT(*) FROM findings WHERE analysis_id=?", (aid,))[0] == len(res.findings)
    custody = [c["action"] for c in EvidenceManager(db).custody_chain(ev["id"])]
    assert custody.count("accessed") == 1


def test_stored_result_integrity(db, case, samples):
    ev = EvidenceManager(db).register(case["id"], samples / "images/IMG_0420.jpg")
    aid, _ = AnalysisService(db).run(case["id"], "image.analyze", ev["id"], sandbox=False)
    with db.tx() as c:
        c.execute("UPDATE analyses SET result_sha256=? WHERE id=?", ("0" * 64, aid))
    with pytest.raises(Exception):
        load_result(db, aid)


def test_target_must_be_inside_evidence(db, case, samples, tmp_path):
    ev = EvidenceManager(db).register(case["id"], samples / "linux/rootfs")
    with pytest.raises(Exception):
        AnalysisService(db).run(case["id"], "ioc.extract", ev["id"], target=tmp_path, sandbox=False)


def test_malformed_input_is_reported_not_crashing(db, case, tmp_path):
    p = tmp_path / "broken.pcap"
    p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 10)
    ev = EvidenceManager(db).register(case["id"], p)
    aid, res = AnalysisService(db).run(case["id"], "network.pcap", ev["id"], sandbox=True)
    assert res.status in ("error", "partial")
    assert db.q1("SELECT status FROM analyses WHERE id=?", (aid,))[0] in ("error", "partial")


def test_missing_dependency_marks_unavailable(db, case, samples, monkeypatch):
    from dft.plugins.base import Dependency, ForensicModule
    from dft.plugins.registry import get_registry

    class Needs(ForensicModule):
        name = "test.needs_missing"
        dependencies = (Dependency("definitely_not_installed_pkg_xyz", package="xyz"),)

        def run(self, ctx):
            raise AssertionError("must not run")
    reg = get_registry()
    reg.modules["test.needs_missing"] = Needs()
    try:
        ev = EvidenceManager(db).register(case["id"], samples / "README.txt")
        aid, res = AnalysisService(db, reg).run(case["id"], "test.needs_missing", ev["id"], sandbox=False)
        assert res.status == "unavailable" and not res.findings
        assert "definitely_not_installed_pkg_xyz" in " ".join(res.errors)
    finally:
        reg.modules.pop("test.needs_missing", None)


def test_user_plugin_loading(dft_home, tmp_path):
    from dft.plugins.registry import PluginRegistry
    d = tmp_path / "plugins"
    d.mkdir()
    (d / "hello.py").write_text('''
from dft.plugins.base import ForensicModule, Option
class Hello(ForensicModule):
    name = "community.hello"
    title = "Hello"
    category = "file"
    options = (Option("greeting", "str", "hi"),)
    def run(self, ctx):
        r = self.new_result(ctx)
        r.add_finding("Greeting", ctx.opt("greeting") + " " + ctx.target.name, "info", "observed")
        return r
MODULES = [Hello]
''')
    (d / "broken.py").write_text("raise RuntimeError('bad plugin')")
    (d / "dup.py").write_text("from dft.modules.file_forensics.module import MODULES as M\nMODULES = M[:1]\n")
    reg = PluginRegistry([d])
    assert "community.hello" in reg.modules
    assert any("bad plugin" in e["error"] for e in reg.load_errors)
    assert any("duplicate" in e["error"] for e in reg.load_errors)
    r = reg.get("community.hello").execute(__import__("dft.plugins.base", fromlist=["x"]).AnalysisContext(d / "hello.py", {"greeting": "hey"}))
    assert r.findings[0].description == "hey hello.py"


def test_timeline_engine(db, analysed):
    from dft.modules.timeline.engine import Timeline, render
    tl = Timeline(db)
    fac = tl.facets(analysed)
    assert fac["range"]["count"] > 20 and {s for s, _ in fac["source"]} >= {"network.pcap", "linux.auth"}
    rows = tl.query(analysed, start="2024-06-10T06:13:00Z", end="2024-06-10T06:22:00Z", include_undated=False)
    assert rows and all("2024-06-10T06:13" <= r["ts_utc"] <= "2024-06-10T06:22:00Z" for r in rows)
    assert all(r["ts_original"] is not None for r in rows)
    cl = tl.correlate(analysed, 900)
    assert any(len(c["sources"]) >= 2 for c in cl)
    piv = tl.correlate(analysed, 60, pivot_id=rows[0]["id"])
    assert piv and piv[0]["pivot"]["id"] == rows[0]["id"]
    csv_text = tl.export(analysed, "csv")
    assert csv_text.splitlines()[0].startswith("id,ts_utc,ts_display,ts_original,ts_precision,tz_note")
    js = json.loads(tl.export(analysed, "json"))
    assert len(js["events"]) == fac["range"]["count"]
    assert render("2024-06-10T06:13:20.123Z", "ms", "Europe/Warsaw").startswith("2024-06-10T08:13:20.123+02:00")
    assert render("2024-06-10", "day", "Europe/Warsaw").startswith("2024-06-10 (date only")
    assert tl.histogram(analysed)
    eid = tl.add_manual(analysed, "2024-06-10T06:00:00Z", "Investigator note: first contact")
    assert any(r["id"] == eid for r in tl.query(analysed, text="first contact"))


def test_search(db, analysed):
    from dft.search.engine import SearchEngine
    se = SearchEngine(db)
    hits = se.search("beaconing", analysed)
    assert hits and any(h["kind"] == "finding" for h in hits)
    assert se.search('"Successful login after brute force"', analysed)
    assert se.search("nonexistentwordzzz", analysed) == []
    assert se.search("bad\"query(", analysed) is not None          # malformed FTS syntax handled
    assert se.history(analysed)[0]["query"]


def test_ioc_correlation_and_export(db, analysed):
    from dft.modules.threat_intelligence.manager import IOCManager
    im = IOCManager(db)
    corr = im.correlate(analysed)
    assert any(c["value"] == "xk7q9vz2mf4lp8rt0wnb3hcy.top" for c in corr)      # seen in pcap AND browser
    stix = json.loads(im.export(analysed, "stix"))
    assert stix["type"] == "bundle" and any(o["type"] == "indicator" for o in stix["objects"])
    assert "ioc_type" in im.export(analysed, "csv").splitlines()[0]


@pytest.mark.parametrize("fmt", ["html", "pdf", "json", "csv"])
def test_reports(db, analysed, fmt, tmp_path):
    from dft.core.cases import CaseManager
    from dft.reporting.generator import generate, verify_report
    CaseManager(db).update(analysed, conclusions="Investigator conclusion text.")
    shot = tmp_path / "s.png"
    from dft.utils.synthetic_files import make_png
    shot.write_bytes(make_png())
    r = generate(db, analysed, fmt, screenshots=[str(shot)], min_severity="low")
    p = Path(r["path"])
    assert p.exists() and verify_report(db, r["id"])["ok"]
    if fmt == "html":
        html = p.read_text()
        for s in ("1. Directly observed facts", "2. Extracted information", "3. Analytical interpretations", "4. Conclusions",
                  "Investigator conclusion text.", "Chain of custody", "Limitations", "Tools and versions", "data:image/png;base64"):
            assert s in html
        assert "hxxp" in html or "[.]" in html          # IOCs defanged
        assert "<script" not in html.lower()             # no active content from evidence
    elif fmt == "pdf":
        assert p.read_bytes()[:5] == b"%PDF-"
        from pypdf import PdfReader
        text = "".join(pg.extract_text() for pg in PdfReader(str(p)).pages)
        assert "Directly observed facts" in text and "Analytical interpretations" in text
    elif fmt == "json":
        d = json.loads(p.read_text())
        assert d["schema"] == "dft-report/1" and set(d["layers"]) == {"observed", "extracted", "interpretation", "conclusion"}
        assert all(f["severity"] != "info" for k in d["layers"] for f in d["layers"][k])
    else:
        with zipfile.ZipFile(p) as z:
            assert {"findings.csv", "evidence.csv", "custody.csv", "timeline.csv", "iocs.csv", "analyses.csv"} <= set(z.namelist())
    p.chmod(0o644)
    p.write_bytes(p.read_bytes() + b"x")
    assert not verify_report(db, r["id"])["ok"]


def test_report_escapes_hostile_content(db, case, tmp_path):
    from dft.core.cases import CaseManager
    from dft.reporting.generator import generate
    CaseManager(db).update(case["id"], description="<script>alert(1)</script>")
    html = Path(generate(db, case["id"], "html")["path"]).read_text()
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_workflows(db, case, samples):
    from dft.automation.workflows import PRESETS, WorkflowStore, run_workflow, validate
    em = EvidenceManager(db)
    em.register(case["id"], samples / "malware/invoice_dropper.exe")
    em.register(case["id"], samples / "documents/invoice_0420.pdf")
    s = run_workflow(db, case["id"], PRESETS["Full triage"], sandbox=False, name="Full triage")
    assert s["failed"] == 0 and s["ok"] >= 5
    assert any(x["action"] == "report" and x["status"] == "ok" for x in s["steps"])
    assert db.q1("SELECT COUNT(*) FROM audit_log WHERE action='workflow.finished'")[0] == 1
    ws = WorkflowStore(db)
    ws.save("mine", {"steps": [{"action": "verify"}]})
    assert ws.get("mine") == {"steps": [{"action": "verify"}]}
    with pytest.raises(ValueError):
        ws.save("Full triage", {"steps": [{"action": "verify"}]})
    for bad in ({}, {"steps": []}, {"steps": [{"action": "rm -rf"}]}, {"steps": [{"action": "module", "module": "nope"}]}):
        with pytest.raises((ValueError, KeyError)):
            validate(bad)


def test_cli(dft_home, samples, tmp_path, capsys):
    from dft.cli import main
    assert main(["case", "create", "CLI case", "--investigator", "Tester"]) == 0
    cid = capsys.readouterr().out.strip()
    assert cid.startswith("CASE-")
    assert main(["-q", "evidence", "add", cid, str(samples / "network/incident.pcap")]) == 0
    capsys.readouterr()
    assert main(["-q", "analyze", cid, "network.pcap", "--evidence", f"{cid}-EV001", "--no-sandbox"]) == 0
    assert "Periodic beaconing" in capsys.readouterr().out
    assert main(["timeline", cid, "--export", "json", "--out", str(tmp_path / "t.json")]) == 0
    assert json.loads((tmp_path / "t.json").read_text())["events"]
    assert main(["report", cid, "--format", "html", "--out", str(tmp_path / "r.html")]) == 0
    assert (tmp_path / "r.html").exists()
    assert main(["evidence", "verify", cid]) == 0
    assert main(["db", "check"]) == 0
    assert main(["quick", "file.identify", str(samples / "images/IMG_0420.jpg")]) == 0
    assert main(["case", "show", "CASE-NOPE"]) == 2
    capsys.readouterr()
    assert main(["ioc", "enrich", cid, "--yes"]) == 2 or "no threat-intelligence provider" in capsys.readouterr().err
