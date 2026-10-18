"""SQLite database access: per-thread connections, migrations, transactions,
backup/restore and integrity checking."""
from __future__ import annotations

import json
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from dft.core.timeutil import now_iso
from dft.database.migrations import MIGRATIONS


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self.migrate()

    # -- connections -------------------------------------------------------
    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(str(self.path), timeout=60, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys = ON")
            c.execute("PRAGMA journal_mode = WAL")
            c.execute("PRAGMA synchronous = FULL")
            self._local.conn = c
        return c

    def close(self):
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    @contextmanager
    def tx(self):
        """Serializable write transaction (BEGIN IMMEDIATE ... COMMIT/ROLLBACK)."""
        with self._write_lock:
            c = self.conn
            if c.in_transaction:  # nested: join outer transaction
                yield c
                return
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            else:
                c.execute("COMMIT")

    def q(self, sql: str, params=()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, params).fetchall()

    def q1(self, sql: str, params=()):
        return self.conn.execute(sql, params).fetchone()

    # -- migrations --------------------------------------------------------
    def migrate(self):
        c = self.conn
        c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, description TEXT, applied_at TEXT)")
        applied = {r[0] for r in c.execute("SELECT version FROM schema_version")}
        for version, desc, sql in MIGRATIONS:
            if version in applied:
                continue
            with self.tx():
                for stmt in _split_sql(sql):
                    c.execute(stmt)
                c.execute("INSERT INTO schema_version VALUES (?,?,?)", (version, desc, now_iso()))

    def schema_version(self) -> int:
        r = self.q1("SELECT MAX(version) FROM schema_version")
        return r[0] or 0

    # -- settings ----------------------------------------------------------
    def get_setting(self, key, default=None):
        r = self.q1("SELECT value FROM settings WHERE key=?", (key,))
        if r is None:
            from dft.core.config import DEFAULT_SETTINGS
            return DEFAULT_SETTINGS.get(key, default)
        return json.loads(r[0])

    def set_setting(self, key, value):
        with self.tx() as c:
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (key, json.dumps(value)))

    def all_settings(self) -> dict:
        from dft.core.config import DEFAULT_SETTINGS
        out = dict(DEFAULT_SETTINGS)
        for r in self.q("SELECT key, value FROM settings"):
            out[r[0]] = json.loads(r[1])
        return out

    # -- maintenance -------------------------------------------------------
    def backup(self, dest: str | Path) -> Path:
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        target = sqlite3.connect(str(dest))
        with target:
            self.conn.backup(target)
        target.close()
        return dest

    def restore(self, src: str | Path):
        src = Path(src)
        test = sqlite3.connect(str(src))
        try:
            ok = test.execute("PRAGMA integrity_check").fetchone()[0]
            if ok != "ok":
                raise ValueError(f"backup failed integrity check: {ok}")
            test.execute("SELECT version FROM schema_version").fetchall()
        finally:
            test.close()
        self.close()
        for suffix in ("-wal", "-shm"):
            Path(str(self.path) + suffix).unlink(missing_ok=True)
        shutil.copy2(src, self.path)
        self.migrate()

    def integrity_check(self) -> dict:
        res = {"sqlite": self.q1("PRAGMA integrity_check")[0],
               "foreign_keys": [dict(r) for r in self.q("PRAGMA foreign_key_check")],
               "schema_version": self.schema_version()}
        from dft.database.audit import verify_chain
        res["audit_chain"] = verify_chain(self, "audit_log")
        res["custody_chain"] = verify_chain(self, "custody")
        res["ok"] = (res["sqlite"] == "ok" and not res["foreign_keys"]
                     and res["audit_chain"]["ok"] and res["custody_chain"]["ok"])
        return res


def _split_sql(sql: str) -> list[str]:
    stmts, buf = [], []
    for line in sql.splitlines():
        buf.append(line)
        if line.rstrip().endswith(";"):
            s = "\n".join(buf).strip()
            if s:
                stmts.append(s)
            buf = []
    tail = "\n".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts
