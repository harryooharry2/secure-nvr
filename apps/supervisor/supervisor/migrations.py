"""Supervisor DB schema (docs/DATABASE_SCHEMA.md §2). Statements are split on ';'."""

MIGRATIONS = [
    """
    CREATE TABLE topology (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      revision INTEGER NOT NULL,
      namespace TEXT NOT NULL
    );
    CREATE TABLE instances (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('camera','manager')),
      slot_index INTEGER NOT NULL,
      desired TEXT NOT NULL CHECK (desired IN ('RUNNING','REMOVED')),
      status TEXT NOT NULL,
      pid INTEGER,
      created_revision INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      removed_at TEXT
    );
    CREATE INDEX instances_kind ON instances(kind, desired);
    CREATE TABLE jobs (
      job_id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      status TEXT NOT NULL,
      request_json TEXT NOT NULL,
      revision INTEGER NOT NULL,
      actor TEXT NOT NULL,
      created_at TEXT NOT NULL,
      finished_at TEXT,
      parent_job_id TEXT
    );
    CREATE TABLE job_items (
      job_id TEXT NOT NULL REFERENCES jobs(job_id),
      target_id TEXT NOT NULL,
      kind TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('ADD','REMOVE')),
      status TEXT NOT NULL,
      error TEXT,
      PRIMARY KEY (job_id, target_id)
    );
    CREATE TABLE camera_sources (
      camera_id TEXT PRIMARY KEY REFERENCES instances(id),
      revision INTEGER NOT NULL,
      type TEXT CHECK (type IN ('MP4','YOUTUBE')),
      asset_id TEXT,
      loop INTEGER,
      video_id TEXT,
      updated_at TEXT NOT NULL,
      CHECK ((type IS NULL AND asset_id IS NULL AND video_id IS NULL)
          OR (type = 'MP4' AND asset_id IS NOT NULL AND video_id IS NULL)
          OR (type = 'YOUTUBE' AND video_id IS NOT NULL AND asset_id IS NULL AND loop IS NULL))
    );
    CREATE TABLE assets (
      asset_id TEXT PRIMARY KEY,
      camera_id TEXT NOT NULL,
      stored_name TEXT NOT NULL,
      original_name TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      duration_sec REAL,
      width INTEGER,
      height INTEGER,
      codec TEXT,
      created_at TEXT NOT NULL
    );
    CREATE TABLE accounts (
      username TEXT PRIMARY KEY,
      password_hash TEXT NOT NULL,
      roles TEXT NOT NULL,
      manager_id TEXT,
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
    CREATE TABLE idempotency (
      scope TEXT NOT NULL,
      key TEXT NOT NULL,
      body_hash TEXT NOT NULL,
      status INTEGER NOT NULL,
      response TEXT NOT NULL,
      created_at_ms INTEGER NOT NULL,
      PRIMARY KEY (scope, key)
    )
    """,
    # v1.1: per-instance demo accounts. `scope` binds an account to one dashboard (camera-01, ...);
    # `demo` marks accounts the demo provisioner owns (disabled whenever demo mode is off).
    """
    ALTER TABLE accounts ADD COLUMN scope TEXT;
    ALTER TABLE accounts ADD COLUMN demo INTEGER NOT NULL DEFAULT 0;
    """,
    # v1.1: operator choices that outlive a restart (window layout); never secrets.
    """
    CREATE TABLE system_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
    """,
]
