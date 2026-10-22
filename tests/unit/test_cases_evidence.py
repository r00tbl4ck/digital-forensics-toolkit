import os
import stat

import pytest

from dft.core.cases import CaseManager
from dft.core.errors import ValidationError
from dft.evidence.manager import EvidenceManager


def test_case_lifecycle(db):
    cm = CaseManager(db)
    c = cm.create("Fraud 2024", "desc", "Inv", "Org", "high", "fraud,finance")
    assert c["id"].startswith("CASE-") and c["status"] == "open"
    assert cm.list(search="fraud")[0]["id"] == c["id"]
    cm.update(c["id"], description="updated", status="in_progress")
    assert cm.get(c["id"])["status"] == "in_progress"
    cm.archive(c["id"])
    assert cm.get(c["id"])["status"] == "archived"
    assert cm.list(include_archived=False) == []
    cm.reopen(c["id"])
    assert cm.get(c["id"])["status"] == "open"
    nid = cm.add_note(c["id"], "first observation", "Inv")
    assert nid and cm.notes(c["id"])[0]["content"] == "first observation"
    assert [h["action"] for h in cm.history(c["id"])][:1] == ["case_created"]
    with pytest.raises(ValidationError):
        cm.create("")


def test_register_copy_is_hashed_verified_and_readonly(db, case, tmp_path):
    src = tmp_path / "file.bin"
    src.write_bytes(os.urandom(50000))
    before = src.stat().st_mtime_ns
    em = EvidenceManager(db)
    ev = em.register(case["id"], src, acquired_by="Tester")
    assert ev["storage_mode"] == "copy" and ev["id"].endswith("-EV001")
    p = ev["storage_path"]
    assert open(p, "rb").read() == src.read_bytes()
    assert not os.stat(p).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
    assert src.stat().st_mtime_ns == before                 # original untouched
    assert all(ev[a] for a in ("md5", "sha1", "sha256", "sha512", "blake2b"))
    assert em.verify(ev["id"])["ok"]
    actions = [c["action"] for c in em.custody_chain(ev["id"])]
    assert actions[0] == "registered" and "verified" in actions


def test_tampered_copy_fails_verification(db, case, tmp_path):
    src = tmp_path / "f"
    src.write_bytes(b"A" * 1000)
    em = EvidenceManager(db)
    ev = em.register(case["id"], src)
    p = ev["storage_path"]
    os.chmod(p, 0o600)
    with open(p, "r+b") as fh:
        fh.write(b"B")
    r = em.verify(ev["id"])
    assert not r["ok"] and "sha256" in r["mismatched"]
    assert em.get(ev["id"])["status"] == "verification_failed"


def test_directory_reference_with_manifest(db, case, tmp_path):
    d = tmp_path / "coll"
    (d / "sub").mkdir(parents=True)
    (d / "sub" / "a.txt").write_text("a")
    em = EvidenceManager(db)
    ev = em.register(case["id"], d)
    assert ev["storage_mode"] == "reference" and ev["manifest_sha256"]
    assert em.verify(ev["id"])["ok"]
    (d / "sub" / "a.txt").write_text("changed")
    assert not em.verify(ev["id"])["ok"]


def test_hashes_are_immutable(db, case, tmp_path):
    src = tmp_path / "f"
    src.write_bytes(b"x")
    em = EvidenceManager(db)
    ev = em.register(case["id"], src)
    with pytest.raises(ValidationError):
        em.update(ev["id"], sha256="0" * 64)
    em.update(ev["id"], notes="seized from desk")
    assert em.get(ev["id"])["notes"] == "seized from desk"


def test_archived_case_rejects_evidence(db, case, tmp_path):
    CaseManager(db).archive(case["id"])
    (tmp_path / "f").write_bytes(b"x")
    with pytest.raises(ValidationError):
        EvidenceManager(db).register(case["id"], tmp_path / "f")


def test_invalid_timezone_rejected(db, case, tmp_path):
    (tmp_path / "f").write_bytes(b"x")
    with pytest.raises(ValidationError):
        EvidenceManager(db).register(case["id"], tmp_path / "f", source_timezone="Mars/Olympus")


def test_case_export_import_roundtrip(db, case, tmp_path):
    src = tmp_path / "f.txt"
    src.write_text("contact evil@example.net at http://203.0.113.9/x")
    em = EvidenceManager(db)
    ev = em.register(case["id"], src)
    from dft.analysis.service import AnalysisService
    AnalysisService(db).run(case["id"], "ioc.extract", ev["id"], sandbox=False)
    cm = CaseManager(db)
    out = cm.export_case(case["id"], tmp_path / "c.dftcase", include_evidence=True)
    assert out.exists()
    with pytest.raises(ValidationError):
        cm.import_case(out)                      # same case already present
    from dft.database.db import Database
    other = Database(tmp_path / "other.sqlite3")
    new_id = CaseManager(other).import_case(out)
    assert new_id == case["id"]
    n = lambda d: d.q1("SELECT COUNT(*) FROM iocs WHERE case_id=?", (case["id"],))[0]
    assert n(other) == n(db) > 0
    assert other.q1("SELECT COUNT(*) FROM findings")[0] == db.q1("SELECT COUNT(*) FROM findings")[0]
    assert other.integrity_check()["ok"]
    other.close()
