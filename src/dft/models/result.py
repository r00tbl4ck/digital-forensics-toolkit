"""Common result model shared by every forensic module.

Findings carry an explicit *kind* so reports can keep four layers apart:

* ``observed``       - directly observed fact (e.g. a hash, a byte value)
* ``extracted``      - information extracted by a parser (e.g. an EXIF author)
* ``interpretation`` - analytic interpretation / indicator (e.g. "possibly packed")
* ``conclusion``     - investigator conclusion (entered by a human, not by modules)
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import asdict, dataclass, field
from typing import Any

from dft.core.timeutil import Stamp, now_iso

FINDING_KINDS = ("observed", "extracted", "interpretation", "conclusion")
SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Finding:
    title: str
    description: str = ""
    severity: str = "info"
    kind: str = "extracted"
    data: dict = field(default_factory=dict)

    def __post_init__(self):
        if self.kind not in FINDING_KINDS:
            raise ValueError(f"invalid finding kind {self.kind}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity {self.severity}")


@dataclass
class Event:
    ts_utc: str | None
    ts_original: str
    ts_precision: str
    tz_note: str
    source: str            # module / artifact family, e.g. "browser.chrome"
    artifact: str          # specific artifact, e.g. "History:visits"
    event_type: str        # e.g. "visit", "logon", "file_modified"
    description: str
    provenance: str = ""   # file path, record number, offset...
    data: dict = field(default_factory=dict)


@dataclass
class IOC:
    ioc_type: str
    value: str
    context: str = ""


@dataclass
class Table:
    name: str
    columns: list[str]
    rows: list[dict]
    truncated: bool = False
    total_rows: int = 0


@dataclass
class ModuleResult:
    module: str
    module_version: str
    target: str
    status: str = "ok"               # ok | partial | error | unavailable | cancelled
    summary: dict = field(default_factory=dict)
    tables: list[Table] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    artifacts: list[dict] = field(default_factory=list)   # output files: {path, description, sha256}
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    tool_versions: dict = field(default_factory=dict)
    options: dict = field(default_factory=dict)
    started_at: str = field(default_factory=now_iso)
    finished_at: str | None = None
    max_rows: int = 200000

    # -- builder helpers -------------------------------------------------
    def add_finding(self, title, description="", severity="info", kind="extracted", **data):
        self.findings.append(Finding(title, description, severity, kind, _jsonable(data)))

    def add_table(self, name: str, rows: list[dict], columns: list[str] | None = None):
        rows = list(rows)
        total = len(rows)
        if columns is None:
            columns = []
            for r in rows[:500]:
                for k in r:
                    if k not in columns:
                        columns.append(k)
        trunc = total > self.max_rows
        if trunc:
            rows = rows[: self.max_rows]
            self.warnings.append(f"table '{name}' truncated to {self.max_rows} of {total} rows")
        self.tables.append(Table(name, columns, [_jsonable(r) for r in rows], trunc, total))

    def add_event(self, stamp: Stamp, source: str, artifact: str, event_type: str, description: str,
                  provenance: str = "", **data):
        d = stamp.as_dict()
        self.events.append(Event(d["ts_utc"], d["ts_original"], d["ts_precision"], d["tz_note"], source,
                                 artifact, event_type, description, provenance, _jsonable(data)))

    def add_ioc(self, ioc_type: str, value: str, context: str = ""):
        self.iocs.append(IOC(ioc_type, value, context[:500]))

    def table(self, name: str) -> Table | None:
        return next((t for t in self.tables if t.name == name), None)

    def finish(self):
        self.finished_at = now_iso()
        return self

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ModuleResult":
        d = dict(d)
        d["tables"] = [Table(**t) for t in d.get("tables", [])]
        d["findings"] = [Finding(**f) for f in d.get("findings", [])]
        d["events"] = [Event(**e) for e in d.get("events", [])]
        d["iocs"] = [IOC(**i) for i in d.get("iocs", [])]
        return cls(**d)


def _jsonable(v: Any):
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_jsonable(x) for x in v]
    if isinstance(v, (bytes, bytearray)):
        return v.hex() if len(v) <= 4096 else v[:4096].hex() + "..."
    if isinstance(v, (_dt.datetime, _dt.date)):
        return v.isoformat()
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(v)
