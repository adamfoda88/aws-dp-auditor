-- AWS Data Protection Auditor: SQLite schema (idempotent; safe to run on every start).
-- Generated columns need SQLite 3.31 or newer.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scan (
  scan_id       INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id    TEXT    NOT NULL,
  scanned_at    TEXT    NOT NULL,                       -- ISO 8601 UTC
  tool_version  TEXT    NOT NULL,
  mode          TEXT    NOT NULL CHECK (mode IN ('aws','demo','import')),
  status        TEXT    NOT NULL DEFAULT 'RUNNING'
                CHECK (status IN ('RUNNING','COMPLETED','COMPLETED_WITH_ERRORS','FAILED')),
  error_message TEXT
);
CREATE TABLE IF NOT EXISTS check_def (
  check_id    TEXT PRIMARY KEY,                          -- e.g. S3_BLOCK_PUBLIC_ACCESS
  service     TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),
  remediation TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS resource (
  resource_id INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  TEXT NOT NULL,
  service     TEXT NOT NULL,
  name        TEXT NOT NULL,
  region      TEXT NOT NULL DEFAULT '',
  UNIQUE (account_id, service, name, region)
);
CREATE TABLE IF NOT EXISTS finding (
  finding_id  INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id     INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  check_id    TEXT    NOT NULL REFERENCES check_def(check_id),
  resource_id INTEGER NOT NULL REFERENCES resource(resource_id),
  severity    TEXT    NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW')),  -- may differ from the check default
  status      TEXT    NOT NULL CHECK (status IN ('PASS','FAIL')),
  evidence    TEXT    NOT NULL DEFAULT '{}',             -- JSON text, shape varies per check
  UNIQUE (scan_id, check_id, resource_id)
);
CREATE TABLE IF NOT EXISTS framework (
  framework_id INTEGER PRIMARY KEY AUTOINCREMENT,
  name         TEXT NOT NULL UNIQUE                      -- PCI-DSS, HIPAA, GDPR
);
CREATE TABLE IF NOT EXISTS control (
  control_id   INTEGER PRIMARY KEY AUTOINCREMENT,
  framework_id INTEGER NOT NULL REFERENCES framework(framework_id),
  reference    TEXT    NOT NULL,                         -- e.g. 3.5.1, Art. 32
  description  TEXT,
  verified     INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),
  UNIQUE (framework_id, reference)
);
CREATE TABLE IF NOT EXISTS check_control (
  check_id   TEXT    NOT NULL REFERENCES check_def(check_id),
  control_id INTEGER NOT NULL REFERENCES control(control_id),
  PRIMARY KEY (check_id, control_id)
);
CREATE TABLE IF NOT EXISTS scan_error (
  error_id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id  INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  check_id TEXT    NOT NULL REFERENCES check_def(check_id),
  message  TEXT    NOT NULL,
  region   TEXT    NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS risk_entry (
  risk_id    INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id    INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  check_id   TEXT    NOT NULL REFERENCES check_def(check_id),
  likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 1 AND 5),
  impact     INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 5),
  score      INTEGER GENERATED ALWAYS AS (likelihood * impact) STORED,
  owner      TEXT,
  status     TEXT    NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','IN_PROGRESS','MITIGATED','ACCEPTED')),
  UNIQUE (scan_id, check_id)
);
CREATE INDEX IF NOT EXISTS idx_finding_scan_status ON finding(scan_id, status);
CREATE INDEX IF NOT EXISTS idx_finding_check       ON finding(check_id);
CREATE INDEX IF NOT EXISTS idx_finding_resource    ON finding(resource_id);
CREATE INDEX IF NOT EXISTS idx_control_framework   ON control(framework_id);
