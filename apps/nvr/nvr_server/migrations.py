"""NVR DB schema (docs/DATABASE_SCHEMA.md §3). Seeds, chain values and AES keys are never stored."""

MIGRATIONS = [
    """
    CREATE TABLE nvr_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE chain_generations (e TEXT PRIMARY KEY, created_at TEXT NOT NULL, reason TEXT NOT NULL);
    CREATE TABLE applied_events (
      event_id TEXT PRIMARY KEY,
      version INTEGER NOT NULL,
      status TEXT NOT NULL,
      applied_at TEXT NOT NULL
    )
    """,
]
