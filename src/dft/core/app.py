"""Application bootstrap shared by the CLI and the GUI."""
from __future__ import annotations

import logging

from dft.core.config import DEFAULT_SETTINGS, data_home, database_path

_DB = None


def setup_logging(verbose: bool = False):
    log_dir = data_home() / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    handlers = [logging.FileHandler(log_dir / "dft.log", encoding="utf-8")]
    if verbose:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s", force=True)


def get_db():
    """Open (and migrate) the case database at $DFT_HOME."""
    global _DB
    if _DB is None:
        from dft.database.db import Database
        _DB = Database(database_path())
    return _DB


def settings(db=None) -> dict:
    db = db or get_db()
    s = dict(DEFAULT_SETTINGS)
    s.update(db.all_settings())
    return s
