"""Ordered schema migrations. Never edit an applied migration - append a new one."""

MIGRATIONS: list[tuple[int, str, str]] = [
    (1, "initial schema", r"""
CREATE TABLE cases (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    investigator TEXT DEFAULT '',
    organization TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','closed','archived')),
    priority TEXT DEFAULT 'normal',
    tags TEXT DEFAULT '',
    conclusions TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    author TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    content TEXT NOT NULL
);
CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT DEFAULT '',
    evidence_type TEXT NOT NULL,
    category TEXT DEFAULT '',
    source_path TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    storage_mode TEXT NOT NULL CHECK (storage_mode IN ('copy','reference')),
    acquisition_type TEXT NOT NULL,
    acquisition_method TEXT DEFAULT '',
    acquired_at TEXT DEFAULT '',
    acquired_by TEXT DEFAULT '',
    source_timezone TEXT DEFAULT '',
    size INTEGER DEFAULT 0,
    md5 TEXT, sha1 TEXT, sha256 TEXT, sha512 TEXT, blake2b TEXT,
    manifest_sha256 TEXT,
    status TEXT NOT NULL DEFAULT 'registered',
    notes TEXT DEFAULT '',
    registered_at TEXT NOT NULL,
    last_verified_at TEXT,
    last_verify_result TEXT
);
CREATE INDEX idx_evidence_case ON evidence(case_id);
CREATE TABLE custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT DEFAULT '',
    details TEXT DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX idx_custody_ev ON custody(evidence_id);
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    case_id TEXT,
    evidence_id TEXT,
    actor TEXT DEFAULT '',
    action TEXT NOT NULL,
    details TEXT DEFAULT '',
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX idx_audit_case ON audit_log(case_id);
CREATE TABLE analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    evidence_id TEXT,
    module TEXT NOT NULL,
    module_version TEXT,
    target TEXT,
    options TEXT DEFAULT '{}',
    status TEXT NOT NULL,
    started_at TEXT, finished_at TEXT,
    summary TEXT DEFAULT '{}',
    result BLOB,
    result_sha256 TEXT,
    tool_versions TEXT DEFAULT '{}',
    error TEXT DEFAULT ''
);
CREATE INDEX idx_analyses_case ON analyses(case_id);
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
    case_id TEXT NOT NULL,
    evidence_id TEXT,
    module TEXT,
    title TEXT NOT NULL,
    description TEXT DEFAULT '',
    severity TEXT DEFAULT 'info',
    kind TEXT DEFAULT 'extracted',
    data TEXT DEFAULT '{}',
    bookmarked INTEGER DEFAULT 0
);
CREATE INDEX idx_findings_case ON findings(case_id);
CREATE TABLE timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    evidence_id TEXT,
    analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
    ts_utc TEXT,
    ts_original TEXT,
    ts_precision TEXT,
    tz_note TEXT,
    source TEXT, artifact TEXT, event_type TEXT,
    description TEXT,
    provenance TEXT,
    data TEXT DEFAULT '{}'
);
CREATE INDEX idx_tl_case_ts ON timeline_events(case_id, ts_utc);
CREATE TABLE iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    tags TEXT DEFAULT '',
    enrichment TEXT DEFAULT '{}',
    UNIQUE(case_id, ioc_type, value)
);
CREATE TABLE ioc_sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    evidence_id TEXT,
    analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
    module TEXT,
    context TEXT
);
CREATE INDEX idx_sight_ioc ON ioc_sightings(ioc_id);
CREATE TABLE ioc_relations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    src_ioc INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    dst_ioc INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,
    source TEXT DEFAULT '',
    UNIQUE(src_ioc, dst_ioc, relation)
);
CREATE TABLE reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    format TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT,
    generated_by TEXT DEFAULT ''
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE workflows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    definition TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE search_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT,
    query TEXT NOT NULL,
    created_at TEXT NOT NULL,
    result_count INTEGER DEFAULT 0
);
CREATE VIRTUAL TABLE search_index USING fts5(
    case_id UNINDEXED, evidence_id UNINDEXED, kind UNINDEXED, ref UNINDEXED,
    title, content, tokenize = 'unicode61'
);
"""),
]
