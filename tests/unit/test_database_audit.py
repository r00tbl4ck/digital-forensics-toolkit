import pytest

from dft.database.audit import audit, custody, verify_chain


def test_migrations_and_settings(db):
    assert db.schema_version() >= 1
    db.set_setting("x", {"a": 1})
    assert db.get_setting("x") == {"a": 1}
    assert db.all_settings()["sandbox_parsers"] is True


def test_audit_chain_detects_tampering(db, case):
    for i in range(5):
        audit(db, "test.action", {"i": i}, case["id"])
    assert verify_chain(db, "audit_log", case["id"])["ok"]
    rows = db.q("SELECT id FROM audit_log WHERE case_id=? ORDER BY id", (case["id"],))
    with db.tx() as c:
        c.execute("UPDATE audit_log SET details='{\"i\": 99}' WHERE id=?", (rows[2]["id"],))
    v = verify_chain(db, "audit_log", case["id"])
    assert not v["ok"] and v["broken_at"] == rows[2]["id"]
    assert not db.integrity_check()["ok"]


def test_audit_chain_detects_deletion(db, case):
    for i in range(4):
        audit(db, "a", {"i": i}, case["id"])
    rows = db.q("SELECT id FROM audit_log WHERE case_id=? ORDER BY id", (case["id"],))
    with db.tx() as c:
        c.execute("DELETE FROM audit_log WHERE id=?", (rows[1]["id"],))
    assert not verify_chain(db, "audit_log", case["id"])["ok"]


def test_custody_writes_audit(db, case):
    custody(db, "EV-X", case["id"], "accessed", {"purpose": "t"})
    assert verify_chain(db, "custody", "EV-X")["ok"]
    assert db.q1("SELECT COUNT(*) FROM audit_log WHERE action='custody:accessed'")[0] == 1


def test_backup_and_restore(db, case, tmp_path):
    b = db.backup(tmp_path / "b.sqlite3")
    from dft.core.cases import CaseManager
    CaseManager(db).create("second")
    assert db.q1("SELECT COUNT(*) FROM cases")[0] == 2
    db.restore(b)
    assert db.q1("SELECT COUNT(*) FROM cases")[0] == 1


def test_restore_rejects_garbage(db, tmp_path):
    bad = tmp_path / "bad.sqlite3"
    bad.write_bytes(b"not a database" * 100)
    with pytest.raises(Exception):
        db.restore(bad)
    assert db.integrity_check()["sqlite"] == "ok"


def test_transaction_rollback(db, case):
    n = db.q1("SELECT COUNT(*) FROM case_notes")[0]
    with pytest.raises(RuntimeError):
        with db.tx() as c:
            c.execute("INSERT INTO case_notes(case_id, created_at, content) VALUES (?,?,?)", (case["id"], "t", "x"))
            raise RuntimeError("boom")
    assert db.q1("SELECT COUNT(*) FROM case_notes")[0] == n
