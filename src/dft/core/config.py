"""Application paths and defaults.

Runtime data lives under ``$DFT_HOME`` (default: ``$XDG_DATA_HOME/dft`` or
``~/.local/share/dft``). Nothing is ever written next to evidence.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

DEFAULT_SETTINGS = {
    "investigator_name": "",
    "investigator_org": "",
    "default_timezone": "UTC",
    # Files up to this size are copied into controlled storage on registration;
    # larger items are referenced read-only in place (documented in the record).
    "copy_threshold_bytes": 2 * 1024 ** 3,
    "hash_algorithms": ["md5", "sha1", "sha256", "sha512", "blake2b"],
    "sandbox_parsers": True,
    "sandbox_memory_limit_mb": 8192,
    "sandbox_cpu_seconds": 7200,
    "max_table_rows": 200000,
    "yara_rule_dirs": [],
    "plugin_dirs": [],
    "volatility_allow_symbol_download": False,
    "ti_virustotal_api_key": "",
    "ti_abuseipdb_api_key": "",
    "ti_otx_api_key": "",
    "theme": "dark",
}


def data_home() -> Path:
    env = os.environ.get("DFT_HOME")
    if env:
        p = Path(env).expanduser()
    elif sys.platform.startswith("win"):
        p = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "DFT"
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        p = Path(base) / "dft"
    p.mkdir(parents=True, exist_ok=True)
    return p


def database_path() -> Path:
    return data_home() / "dft.sqlite3"


def cases_root() -> Path:
    p = data_home() / "cases"
    p.mkdir(parents=True, exist_ok=True)
    return p


def user_plugin_dir() -> Path:
    p = data_home() / "plugins"
    p.mkdir(parents=True, exist_ok=True)
    return p


def package_data_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "data"


def bundled_yara_dir() -> Path:
    return package_data_dir() / "yara"
