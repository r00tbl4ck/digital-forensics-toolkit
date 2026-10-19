"""Safe SQLite access for evidence databases.

Evidence databases are never opened in place: the file and any -wal/-shm/
-journal companions are copied into a private temp directory and the copy
is opened. This works for databases locked by a running browser, never
modifies the original, and still incorporates uncommitted WAL content
(which is reported, because it may contain recent activity).
"""
from __future__ import annotations

import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path


class _Con(sqlite3.Connection):
    companions: list[str] = []


@contextmanager
def open_copy(path: str | Path):
    src = Path(path)
    tmp = Path(tempfile.mkdtemp(prefix="dft-sqlite-"))
    try:
        dst = tmp / "db.sqlite"
        shutil.copyfile(src, dst)
        companions = []
        for suf in ("-wal", "-shm", "-journal"):
            c = Path(str(src) + suf)
            if c.exists():
                shutil.copyfile(c, Path(str(dst) + suf))
                companions.append(suf)
        con = sqlite3.connect(f"file:{dst}?mode=rw", uri=True, factory=_Con)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only = ON")
        con.companions = companions
        try:
            yield con
        finally:
            con.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def tables(con) -> list[str]:
    return [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]


def columns(con, table) -> list[str]:
    return [r[1] for r in con.execute(f'PRAGMA table_info("{table}")')]


def is_sqlite(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False
