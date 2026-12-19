"""Security DB schema (docs/DATABASE_SCHEMA.md §1). No private keys, raw tokens or session keys are stored."""

MIGRATIONS = [
    """
    CREATE TABLE principals (
      id TEXT PRIMARY KEY,
      role TEXT NOT NULL CHECK (role IN ('security','nvr','camera','manager')),
      status TEXT NOT NULL CHECK (status IN ('PENDING','ACTIVE','REVOKED','DECOMMISSIONED')),
      renewal_requested INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE enrollment_requests (
      request_id TEXT PRIMARY KEY,
      principal_id TEXT NOT NULL,
      role TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING_REVIEW','APPROVED','DENIED','COMPLETED','EXPIRED','FAILED')),
      poll_secret_hash TEXT NOT NULL,
      token_delivered INTEGER NOT NULL DEFAULT 0,
      nvr_id TEXT,
      reason TEXT,
      decided_by TEXT,
      decided_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX enrollment_requests_principal ON enrollment_requests(principal_id);
    CREATE TABLE enrollment_tokens (
      token_hash TEXT PRIMARY KEY,
      request_id TEXT NOT NULL REFERENCES enrollment_requests(request_id),
      principal_id TEXT NOT NULL,
      role TEXT NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      consumed_at TEXT
    );
    CREATE TABLE certificates (
      serial TEXT PRIMARY KEY,
      principal_id TEXT NOT NULL REFERENCES principals(id),
      role TEXT NOT NULL,
      subject TEXT NOT NULL,
      fingerprint TEXT NOT NULL UNIQUE,
      public_key_fp TEXT NOT NULL,
      not_before TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING_PROOF','ACTIVE','REVOKED','SUPERSEDED')),
      request_id TEXT NOT NULL,
      challenge_hash TEXT,
      pem TEXT NOT NULL,
      revoked_at TEXT,
      revoke_reason TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX certificates_principal ON certificates(principal_id, status);
    CREATE TABLE assignments (
      camera_id TEXT PRIMARY KEY REFERENCES principals(id),
      nvr_id TEXT NOT NULL REFERENCES principals(id),
      assigned_by TEXT NOT NULL,
      assigned_at TEXT NOT NULL
    );
    CREATE TABLE access_requests (
      request_id TEXT PRIMARY KEY,
      manager_id TEXT NOT NULL,
      nvr_id TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','DENIED','CANCELLED')),
      version INTEGER NOT NULL DEFAULT 1,
      reason TEXT,
      decided_by TEXT,
      decided_at TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE grants (
      grant_id TEXT PRIMARY KEY,
      manager_id TEXT NOT NULL,
      nvr_id TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('ACTIVE','REVOKING','REVOKED')),
      version INTEGER NOT NULL,
      auth_version INTEGER NOT NULL,
      revoke_reason TEXT,
      revoke_event_id TEXT,
      revoke_completed_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE (manager_id, nvr_id)
    );
    CREATE TABLE nvr_versions (
      nvr_id TEXT PRIMARY KEY,
      version INTEGER NOT NULL
    );
    CREATE TABLE outbox (
      event_id TEXT PRIMARY KEY,
      nvr_id TEXT NOT NULL,
      version INTEGER NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('GRANT','ASSIGNMENT','CERT_REVOKED')),
      payload TEXT NOT NULL,
      effective_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      next_attempt_ms INTEGER NOT NULL DEFAULT 0,
      last_error TEXT,
      ack_at TEXT,
      ack_status TEXT,
      applied_at TEXT,
      UNIQUE (nvr_id, version)
    );
    CREATE TABLE camera_states (
      camera_id TEXT PRIMARY KEY,
      nvr_id TEXT NOT NULL,
      connection TEXT NOT NULL,
      input_type TEXT,
      fps REAL,
      bitrate_bps INTEGER,
      last_rx_ms INTEGER,
      errors INTEGER,
      reported_at_ms INTEGER NOT NULL
    );
    CREATE TABLE nvr_leases (
      nvr_id TEXT PRIMARY KEY,
      last_sync_ms INTEGER NOT NULL,
      lease_expires_ms INTEGER NOT NULL
    );
    CREATE TABLE audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ts_utc TEXT NOT NULL,
      actor TEXT NOT NULL,
      target TEXT,
      action TEXT NOT NULL,
      result TEXT NOT NULL,
      reason_code TEXT,
      request_id TEXT,
      key_id TEXT
    );
    CREATE INDEX audit_ts ON audit_log(ts_utc)
    """,
]
