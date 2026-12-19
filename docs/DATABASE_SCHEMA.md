# 데이터베이스 스키마

SQLite(WAL, `foreign_keys=ON`, `busy_timeout=5000`). DB 파일은 `var/db/`(0700) 아래 0600 권한. 마이그레이션 원본은 각 서비스의 `migrations.py`이며 `schema_version` 테이블로 버전을 관리한다.
**어떤 테이블에도 개인키, AES 키, 체인 시드·값, 원문 토큰, 평문 영상을 저장하지 않는다.**

## 1. Security DB (`var/db/security.db`)

```sql
CREATE TABLE principals (
  id TEXT PRIMARY KEY,                 -- UUID 문자열
  role TEXT NOT NULL CHECK (role IN ('security','nvr','camera','manager')),
  status TEXT NOT NULL CHECK (status IN ('PENDING','ACTIVE','REVOKED','DECOMMISSIONED')),
  renewal_requested INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE enrollment_requests (
  request_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL, role TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING_REVIEW','APPROVED','DENIED','COMPLETED','EXPIRED','FAILED')),
  poll_secret_hash TEXT NOT NULL,      -- SHA-256(pollSecret)
  token_delivered INTEGER NOT NULL DEFAULT 0,
  nvr_id TEXT, reason TEXT, decided_by TEXT, decided_at TEXT, created_at TEXT NOT NULL
);
CREATE TABLE enrollment_tokens (
  token_hash TEXT PRIMARY KEY,         -- SHA-256(token), 원문 저장 금지
  request_id TEXT NOT NULL REFERENCES enrollment_requests(request_id),
  principal_id TEXT NOT NULL, role TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL, consumed_at TEXT
);
CREATE TABLE certificates (
  serial TEXT PRIMARY KEY,             -- 16진수
  principal_id TEXT NOT NULL REFERENCES principals(id),
  role TEXT NOT NULL, subject TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,    -- SHA-256(DER) 16진수
  public_key_fp TEXT NOT NULL,         -- SHA-256(SPKI)
  not_before TEXT NOT NULL, expires_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING_PROOF','ACTIVE','REVOKED','SUPERSEDED')),
  request_id TEXT NOT NULL, challenge_hash TEXT, pem TEXT NOT NULL,
  revoked_at TEXT, revoke_reason TEXT, created_at TEXT NOT NULL
);
CREATE TABLE assignments (
  camera_id TEXT PRIMARY KEY REFERENCES principals(id),
  nvr_id TEXT NOT NULL REFERENCES principals(id),
  assigned_by TEXT NOT NULL, assigned_at TEXT NOT NULL
);
CREATE TABLE access_requests (
  request_id TEXT PRIMARY KEY, manager_id TEXT NOT NULL, nvr_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','DENIED','CANCELLED')),
  version INTEGER NOT NULL DEFAULT 1, reason TEXT,
  decided_by TEXT, decided_at TEXT, created_at TEXT NOT NULL
);
CREATE TABLE grants (
  grant_id TEXT PRIMARY KEY, manager_id TEXT NOT NULL, nvr_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE','REVOKING','REVOKED')),
  version INTEGER NOT NULL,            -- 행 버전(낙관적 동시성)
  auth_version INTEGER NOT NULL,       -- 승인 시점 NVR 권한 버전
  revoke_reason TEXT, revoke_event_id TEXT, revoke_completed_at TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE (manager_id, nvr_id)          -- 복합 유일 제약
);
CREATE TABLE nvr_versions (nvr_id TEXT PRIMARY KEY, version INTEGER NOT NULL);
CREATE TABLE outbox (
  event_id TEXT PRIMARY KEY, nvr_id TEXT NOT NULL, version INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('GRANT','ASSIGNMENT','CERT_REVOKED')),
  payload TEXT NOT NULL,               -- JSON (비밀 없음)
  effective_at TEXT NOT NULL, created_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt_ms INTEGER NOT NULL DEFAULT 0,
  last_error TEXT, ack_at TEXT, ack_status TEXT, applied_at TEXT,
  UNIQUE (nvr_id, version)
);
CREATE TABLE camera_states (
  camera_id TEXT PRIMARY KEY, nvr_id TEXT NOT NULL, connection TEXT NOT NULL,
  input_type TEXT, fps REAL, bitrate_bps INTEGER, last_rx_ms INTEGER, errors INTEGER,
  reported_at_ms INTEGER NOT NULL
);
CREATE TABLE nvr_leases (nvr_id TEXT PRIMARY KEY, last_sync_ms INTEGER NOT NULL, lease_expires_ms INTEGER NOT NULL);
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts_utc TEXT NOT NULL, actor TEXT NOT NULL, target TEXT, action TEXT NOT NULL,
  result TEXT NOT NULL, reason_code TEXT, request_id TEXT, key_id TEXT   -- key_id = 공개 키/인증서 지문
);
CREATE INDEX audit_ts ON audit_log(ts_utc);
```

## 2. Supervisor DB (`var/db/supervisor.db`)

```sql
CREATE TABLE topology (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, namespace TEXT NOT NULL);
CREATE TABLE instances (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK (kind IN ('camera','manager')),
  slot_index INTEGER NOT NULL, desired TEXT NOT NULL CHECK (desired IN ('RUNNING','REMOVED')),
  status TEXT NOT NULL,                -- STARTING|RUNNING|STOPPING|REMOVED|FAILED
  pid INTEGER, created_revision INTEGER NOT NULL, created_at TEXT NOT NULL, removed_at TEXT
);
CREATE TABLE jobs (
  job_id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL,
  request_json TEXT NOT NULL, revision INTEGER NOT NULL, actor TEXT NOT NULL,
  created_at TEXT NOT NULL, finished_at TEXT, parent_job_id TEXT
);
CREATE TABLE job_items (
  job_id TEXT NOT NULL REFERENCES jobs(job_id), target_id TEXT NOT NULL,
  kind TEXT NOT NULL, action TEXT NOT NULL CHECK (action IN ('ADD','REMOVE')),
  status TEXT NOT NULL, error TEXT, PRIMARY KEY (job_id, target_id)
);
CREATE TABLE camera_sources (
  camera_id TEXT PRIMARY KEY REFERENCES instances(id),
  revision INTEGER NOT NULL,
  type TEXT CHECK (type IN ('MP4','YOUTUBE')),
  asset_id TEXT, loop INTEGER, video_id TEXT,
  updated_at TEXT NOT NULL,
  CHECK ((type IS NULL AND asset_id IS NULL AND video_id IS NULL)
      OR (type = 'MP4' AND asset_id IS NOT NULL AND video_id IS NULL)
      OR (type = 'YOUTUBE' AND video_id IS NOT NULL AND asset_id IS NULL AND loop IS NULL))
);
CREATE TABLE assets (
  asset_id TEXT PRIMARY KEY, camera_id TEXT NOT NULL, stored_name TEXT NOT NULL,  -- 무작위 이름, var/assets
  original_name TEXT NOT NULL, size_bytes INTEGER NOT NULL, duration_sec REAL, width INTEGER, height INTEGER,
  codec TEXT, created_at TEXT NOT NULL
);
CREATE TABLE accounts (
  username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,   -- scrypt$n$r$p$salt$hash
  roles TEXT NOT NULL, manager_id TEXT, disabled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
CREATE TABLE idempotency (
  scope TEXT NOT NULL, key TEXT NOT NULL, body_hash TEXT NOT NULL,
  status INTEGER NOT NULL, response TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (scope, key)
);
```

화면 공유 승인·captureId·세션은 메모리에만 둔다(PRD 6절).

## 3. NVR DB (`var/db/nvr.db`)

```sql
CREATE TABLE nvr_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  -- grant_version: 마지막 적용 권한 버전
  -- view_key_generation: 마지막으로 사용한 g (재기동 시 +1)
CREATE TABLE chain_generations (e TEXT PRIMARY KEY, created_at TEXT NOT NULL, reason TEXT NOT NULL);
  -- 사용한 체인 세대 e(UUID) 기록. 시드·체인 값은 저장하지 않는다.
CREATE TABLE applied_events (event_id TEXT PRIMARY KEY, version INTEGER NOT NULL, status TEXT NOT NULL, applied_at TEXT NOT NULL);
```

## 4. 에이전트 상태 파일

`var/agents/<role>-<id>/` (디렉터리 0700, 파일 0600):

| 파일 | 내용 |
|---|---|
| `enrollment.json` | `{status, requestId, reason, serial, fingerprint, expiresAt, updatedAt, staged:{requestId, serial}}` (비밀 없음) |
| `cert.pem` | 현재 인증서(공개) |
| `cert.staged.pem` | 증명 완료 전 새 인증서(등록·갱신 중에만 존재) |

개인키는 Keychain(`com.securenvr` / `<role>:<id>`), 증명 전 새 키는 `<role>:<id>#staged`, 등록 폴링 비밀은 `poll:<role>:<id>`.
