# API Contracts (v1, 대시보드 분리 v1.1 포함)

- 접두사 `/v1`. 제어 API는 JSON, 키 묶음·영상은 인증된 바이너리 채널(CBOR over WebSocket).
- UI에서 키 묶음을 조회하는 API는 없다.
- 기계 판독용 명세: `contracts/openapi.json`(`make openapi`로 게이트웨이 경로에서 생성), `contracts/ws-messages.md`(CBOR 메시지).
  핸들러가 본문을 직접 검사(허용 필드 집합·PRD 오류 모델)하므로 OpenAPI에는 경로·메서드·매개변수만 있고, 요청·응답 본문은 이 문서가 기준이다.
- 공통 측정 필드: 프로세스 상태 응답의 `process: {cpuPercent, rssBytes}`와 `crypto: {aesGcmSeal, aesGcmOpen, hmacMacKey, hmacMediaTag, chainSha256, hpkeSeal, hpkeOpen, signatureSign, signatureVerify}`(프로세스 시작 이후 누적 호출 수, AT-18 계측). 값은 개수뿐이며 키·평문을 담지 않는다.

## 0. 공통 규칙

| 항목 | 규칙 |
|---|---|
| 인증(브라우저) | 통합 콘솔(8443): 슬롯별 세션 쿠키 `__Host-nvr-<slot>` (security, nvr, camera, lab, viewer). 대시보드 포트(v1.1, §6): 대시보드별 쿠키 `__Host-nvr-i-<key>`(예: `__Host-nvr-i-camera-01`) + 세션이 그 대시보드 키에 묶임. localhost 쿠키는 포트와 무관하게 공유되므로 포트로 격리하지 않는다 |
| 변경 요청 헤더 | `X-CSRF-Token: <슬롯 세션 토큰>`, `Idempotency-Key: <UUID>` (POST/PUT/DELETE 필수), `Origin`은 요청을 받은 대시보드 자신의 출처여야 함 |
| 멱등성 | 같은 (사용자, 메서드, 경로, 키) + 같은 본문 → 저장된 응답 재생. 다른 본문 → 409 `IDEMPOTENCY_CONFLICT` |
| 오류 본문 | `{"code": str, "message": str, "requestId": str, "retryable": bool}` |
| 상태 코드 | 401 인증 실패, 403 권한 부족, 409 버전 충돌, 413 크기 초과, 422 입력 오류, 503 의존 서비스 장애 |
| 캐시 | 모든 응답 `Cache-Control: no-store` |

### 역할

| 역할 | 슬롯 | 계정(초기) | 허용 |
|---|---|---|---|
| lab_operator | lab | `lab` | `/v1/lab/*` |
| security_approver | security | `secadmin` | `/v1/security/*`, 승인·회수 |
| nvr_operator | nvr | `nvrop` | `/v1/nvr/*`, NVR 라이브 |
| camera_operator | camera | `camop`, `camop2` | `/v1/cameras/*` |
| viewer | viewer | Manager별 `viewer-xxxxxxxx` | `/v1/viewer/*`, `/v1/access-requests`(본인), 본인 Manager 라이브 |

## 1. 게이트웨이 (HTTPS 127.0.0.1:8443)

### 1.1 인증

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| POST /v1/auth/login | `{slot, username, password}` (CSRF·멱등 키 면제) | 200 `{username, roles, csrfToken, managerId}` + Set-Cookie |
| POST /v1/auth/logout | `{slot}` | 204 |
| GET /v1/auth/session?slot= | | `{authenticated, username, roles, csrfToken, managerId, dashboard, scope}` |

### 1.2 실험 환경 (lab_operator)

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| GET /v1/lab/topology | | `{revision, cameras:[{id,index,status}], managers:[{id,index,status,viewerUsername}], limits:{min:1,max:8}}` |
| PUT /v1/lab/topology | `{cameraCount, managerCount, removeIds[], revision, dryRun}` | dryRun: 200 `{plan:{current, target, addCameras[], addManagers[], removeCameras[], removeManagers[]}}`; 적용: 202 `{jobId, revision}`; revision 불일치 409; 범위 밖·감소 시 ID 수 불일치 422 |
| GET /v1/lab/jobs/{id} | | `{jobId, status: RUNNING|SUCCEEDED|PARTIAL|FAILED, items:[{targetId, kind, action, status, error}], credentials:[{managerId, username, password}]}` (credentials는 생성 직후 1회) |
| POST /v1/lab/jobs/{id}/retry | | 202 `{jobId}` 실패 항목만 재시도 |
| GET /v1/lab/jobs | | 최근 작업 목록 |

### 1.3 카메라 (camera_operator)

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| GET /v1/cameras | | `[{id, index, source, agent}]` |
| GET /v1/cameras/{id} | | `{id, index, instanceStatus, source:{revision, type, assetId, loop, videoId, asset, state}, agent:{§5 /status}}` |
| POST /v1/cameras/{id}/enroll | | 202 `{registration}` (등록 요청) |
| POST /v1/cameras/{id}/assets | multipart `file` (≤1 GiB, MP4 컨테이너, 영상 트랙 필수) | 201 `{assetId, fileName, sizeBytes, durationSec, width, height, codec}`; 413; 422 `INVALID_MEDIA`(ffprobe 실패, 영상 트랙 없음, FFmpeg 전체 패킷 읽기에서 잘림·손상 발견) |
| GET /v1/cameras/{id}/assets/{assetId}/preview | | MP4 바이트(해당 카메라 운영자 전용) |
| PUT /v1/cameras/{id}/source | `{revision, type:"MP4", assetId, loop}` 또는 `{revision, type:"YOUTUBE", youtubeUrl}` | 200 `{sourceRevision, sourceState, assetId|videoId}`. 검사 순서: 입력 오류(혼합 필드·미지원 유형·`INVALID_URL`·`UNKNOWN_ASSET`) 422 → 송신 중 409 `STREAMING` → revision 불일치 409. 잘못된 입력은 송신 상태와 무관하게 그 입력에서만 거부된다 |
| POST /v1/cameras/{id}/capture-sessions | `{type:"YOUTUBE", sourceRevision}` | 201 `{captureId, captureHandle, playerPath, expiresAt}` (10분 유효, 이전 세션 폐기) |
| GET /v1/player/{captureHandle} | | `{cameraId, videoId}` (재생 탭 전용) |
| POST /v1/cameras/{id}/start | `{sourceRevision, captureId?}` | 202 `{jobId, sendState:"STARTING"}`; READY 아님 409, 미등록 409 `NOT_ENROLLED`. MP4에 captureId 422 `MIXED_FIELDS`. captureId가 없거나 다른 카메라·계정·세션·revision이거나 이미 사용됨 403 `CAPTURE_REJECTED` |
| POST /v1/cameras/{id}/stop | `{sourceRevision}` | 200 `{sendState}` (자원 해제 후, 캡처 세션 폐기) |
| POST /v1/cameras/{id}/playback | `{action: play|pause|seek|ended, positionSec?, sourceRevision?}` | 200 에이전트 `/status`. Camera 화면 원본 플레이어 조작(v1.1 §4). revision 불일치 409 `REVISION_CONFLICT` |
| WSS /v1/ui/cameras/{id}/presence | (메시지 없음, 열려 있는 동안 화면 연결) | 데모 모드에서 그 카메라의 마지막 연결이 닫히고 `DEMO_DISCONNECT_GRACE_S`(기본 3초) 안에 다시 열리지 않으면 송신 중지(`DISCONNECTED`). 세션 만료 시 close 4401 |
| WSS /v1/ui/cameras/{id}/capture | 첫 텍스트 메시지 `{"captureId": "..."}`, 이후 WebM 바이너리 | 카메라별 동시 1개. 미승인·만료·다른 카메라·다른 세션·이미 사용됨 → close 4403 |

**captureId는 1회용이다.** 에이전트가 수락한 start 1회(에이전트가 거부하면 다시 쓸 수 있음)와 캡처 소켓 1회에만 유효하다. 소켓이 끝나거나(공유 종료) 중지·입력 변경·재발급되면 폐기된다. 다시 송신하려면 새 캡처 세션과 새 탭 공유 승인이 필요하다(AT-20 "재승인 전 재시작 불가").

### 1.4 NVR (nvr_operator)

| 메서드·경로 | 결과 |
|---|---|
| GET /v1/nvr/status | `{nvrId, registration, enrollError, listening, lease:{valid, expiresInMs, syncError}, grantVersion, viewKeyGeneration, chain:{generation(공개 식별자), interval, remaining, lastDisclosed, deltaMs, d, L, endsInMs, next}, managers:{connected, ready, active, sessions}, publishing:{paused, sealed, resealed, rekeys, rekeyMs, disclosureLateMs}, channels:[{cameraId, streamId, keyId, connected, online, inputType, sendState, lastRxMs, fps, bitrateBps, received, dropped, tagFailures, rejects, codec, viewers, assigned, displayLatencyMs}], serverTimeMs, process, crypto}`. `dropped`는 느린 브라우저 구독자 큐에서 버린 조각 수 |
| POST /v1/nvr/enroll | 202 서버 등록 요청 |
| POST /v1/nvr/channels/{cameraId}/reconnect | 200 (카메라 연결 종료 → 새 키·streamID로 재접속) |
| POST /v1/nvr/rekey | 202 시청 키 교체(g+1) |
| WSS /v1/ui/live/{cameraId}?view=nvr | P2 검증된 fMP4 |

### 1.5 Security (security_approver)

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| GET /v1/security/overview | | `{nvrId, caFingerprint, principals, certificates, registrations, assignments, accessRequests, grants, outbox, nvrVersion, cameraStates, nvrLease, serverTimeMs, crypto}` |
| POST /v1/security/registrations/{requestId}/decision | `{decision: APPROVE|DENY, reason, nvrId?}` | `{status}` (카메라 승인 시 nvrId 배정) |
| POST /v1/security/assignments | `{cameraId, nvrId}` | `{version}` |
| POST /v1/access-requests/{id}/decision | `{decision, reason, version, nvrId}` | `{status, grantId, notification:{eventId, version}}` |
| POST /v1/grants/{id}/revoke | `{reason, version}` | 202 `{grantId, status:"REVOKING"}` |
| GET /v1/grants/{id} | | `{status, revokeCompletedAt}` |
| POST /v1/security/certificates/{serial}/revoke | `{reason}` | `{status:"REVOKED"}` |
| POST /v1/security/certificates/{serial}/renew | | `{renewalRequested:true}` |
| GET /v1/security/audit?q=&action=&limit= | | 감사 목록 |

### 1.6 시청 (viewer, 본인 Manager에만 라우팅)

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| GET /v1/viewer/status | | `{managerId, registration, enrollError, access:{status, requestId, nvrId, reason, authVersion, error}, wantConnected, connection, error, boot:{g, e, checkpoint, keyReceived, anchorVerified, version, boots, resyncs, qFloor}, verifier:{pending, pendingBytes, stats}, channels:[{cameraId, pending, chain, hmac, aead, latencyMs, authLatencyMs, sendAuthLatencyMs, lastOkMs, delivered, fps, bitrateBps, failures, viewers, queueDropped}], process, crypto}`. `authLatencyMs` = 수신→인증, `sendAuthLatencyMs` = NVR sendNs→인증 완료(AT-12 기준), `failures` = 단계별 거부 수(`header_fail`, `safety_fail`, `duplicate`, `chain_fail`, `hmac_fail`, `aead_fail`, `expired_fail`, `order_drop`, `dropped`), `queueDropped` = 느린 브라우저 구독자 큐에서 버린 수 |
| POST /v1/viewer/enroll | | 202 |
| POST /v1/access-requests | `{nvrId}` | 201 `{requestId, status:"PENDING"}` |
| POST /v1/viewer/connect, /disconnect | | 202 |
| WSS /v1/ui/live/{cameraId}?view=manager | | TESLA·HMAC·GCM 검증된 fMP4 |

### 1.7 실시간 상태

`GET /v1/ui/events?dashboard=security|nvr|camera|lab|manager[&cameraId=]` — SSE, 1초마다 `event: state` JSON. 역할별 백엔드는 서버가 선택.
v1.1 즉시 전달 이벤트(1초 주기와 별도, 발생 즉시):

| event | data | 대상 |
|---|---|---|
| `stream` | `{type, cameraId, cameraName, streamId, state, stateVersion, timestamp, lastFrameSequence, transmission, presence, playback, reason, receivedMs}` | security 외 모든 화면(Camera 화면은 볼 수 있는 카메라만). 연결 직후 현재 상태를 한 번씩 보냄 |
| `system` | §6 `GET /v1/system/overview` (처음 1회는 `events` 포함) | nvr |
| `log` / `log-cleared` | `{channel, entry:{id, ts, type, level, message, source}}` | nvr |
| `source` | 입력 변경 | camera |
| `logout` | `{}` | 세션이 끝난 화면 |

`type`: `CAMERA_STREAM_STARTED`, `CAMERA_STREAM_PAUSED`, `CAMERA_STREAM_RESUMED`, `CAMERA_STREAM_STOPPED`, `CAMERA_STREAM_ENDED`,
`CAMERA_DISCONNECTED`, `CAMERA_SOURCE_CHANGED`, `CAMERA_STREAM_ERROR`, `CAMERA_STATE`(그 외 전이). `state`:
`IDLE|READY|PLAYING|PAUSED|STOPPED|ENDED|DISCONNECTED|ERROR`. `stateVersion`은 카메라마다 엄격히 증가(벽시계 ms 시드, 재기동 후에도 증가)하며
화면은 더 작은 버전을 버린다. 이벤트에 키·nonce·평문은 없다.

### 1.8 라이브 영상 프레임 형식 (게이트웨이 → 브라우저)

바이너리 메시지 하나 = `uint32be(headerLen) ‖ JSON header ‖ fMP4 bytes`.
header: `{kind:"init"|"media", streamId(전체 UUID), seq, captureMs, ptsUs, durationUs, verifiedMs, codec?(init), frames?(media)}`.
`view=manager`이면 `authMs`(수신→인증), `sendAuthMs`(NVR sendNs→인증), `q`(P4 nonce 계수)가 추가된다.
브라우저 → 서버 텍스트 메시지 `{type:"display", samples:[latencyMs…]}`(지연 계측만).
같은 코덱의 새 streamID(예: MP4 반복의 다음 회차)는 새 init으로 시작하며, 브라우저는 플레이어를 유지한 채 캡처 시각 기준으로 이어 붙인다.

## 2. Security 등록 서버 (TLS 1.3 서버 인증, 127.0.0.1:9443)

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| POST /v1/enrollment-requests | `{role, principalId, requestId, pollSecretHash}` | 201 `{requestId, status:"PENDING_REVIEW"}` |
| GET /v1/enrollment-requests/{requestId} | 헤더 `X-Poll-Secret` | `{status, token?}` (token은 승인 후 1회) |
| POST /v1/enrollments | `{token, principalId, role, requestId, ephemeralPublicKey(b64)}` | `{certificatePem, caPem, sealedKey(b64: enc‖ct), challenge(b64), fingerprint, serial}`; 토큰 재사용·만료·불일치 401 |
| POST /v1/enrollments/{requestId}/proof | `{signature(b64), challenge(b64)}` | `{status:"ACTIVE", serial, fingerprint}`; 서명·challenge 불일치·10분 초과 401 `PROOF_FAILED`(인증서 폐기, 재등록 필요) |
| DELETE /v1/enrollment-requests/{requestId} | 헤더 `X-Poll-Secret` | `{status:"WITHDRAWN"}` (완료 전 제거된 에이전트의 요청 철회) |

## 3. Security 내부 mTLS (127.0.0.1:9444)

| 메서드·경로 | 클라이언트 인증서 | 입력 | 결과 |
|---|---|---|---|
| GET /v1/internal/grants | nvr | | `{nvrId, version, grants:[{managerId, status, grantVersion}], cameras:[id], principals:{id:{role, activeSerials}}, leaseExpiresAtMs, leaseSeconds}` |
| POST /v1/internal/camera-states | nvr | `{states:[{cameraId, connection, inputType, fps, bitrateBps, lastRxMs, errors}]}` | `{receivedAtMs}` |
| POST /v1/internal/grant-events/{eventId}/applied | nvr | `{version, viewKeyGeneration}` | `{ok}` (멱등. 회수 이벤트는 이 보고로 REVOKING → REVOKED. 보고가 10초 안에 없으면 Security가 같은 이벤트를 다시 보내 재확인) |
| POST /v1/access-requests | manager | `{nvrId, requestId}` | `{requestId, status}` |
| GET /v1/access-requests/mine | manager | | `{requests:[…], grants:[{nvrId, status, authVersion}]}` |
| GET /v1/principals/self | 모두 | | `{status, role, renewalRequested, expiresAt, assignment}` |
| POST /v1/principals/self/decommission | 모두 | `{reason}` | `{status, pendingRevocation}` |
| GET /v1/principals/self/decommission | 모두 | | `{completed}` |
| POST /v1/certificates/renew | 모두 | `{requestId, ephemeralPublicKey}` | P1 봉인 응답 |
| POST /v1/certificates/renew/{requestId}/proof | 모두 | `{signature, challenge}` | `{status}` |

## 4. NVR mTLS (127.0.0.1:9543)

| 경로 | 클라이언트 | 내용 |
|---|---|---|
| POST /v1/internal/grant-events | security | 본문 `{eventId, nvrId, version, kind, payload, effectiveAt}` → `{eventId, version, status: APPLIED|DUPLICATE|RESYNCED}`. `GRANT`는 DUPLICATE(5초 동기화가 먼저 반영한 경우 포함)여도 키 교체 확인 후 `applied`를 보고 |
| WSS /v1/ingest | camera(배정된) | P2 메시지(`contracts/ws-messages.md`) |
| WSS /v1/view | manager(승인된) | HELLO, BOOT, KEY_ACK, CHANNELS, DATA, DISCLOSE, REKEY, CHANNEL_RESET, INIT_REQ, CHAIN_ALERT, PAUSE, ERROR |

이벤트 종류: `GRANT` `{managerId, status: ACTIVE|REVOKED}`, `ASSIGNMENT` `{cameraId, status: ASSIGNED|UNASSIGNED}`, `CERT_REVOKED` `{principalId, serial}`.
WebSocket 종료 코드: 4000 운영자 재접속 요청(새 키·streamID로 즉시 재연결), 4401 인증 실패, 4403 권한 없음, 4409 세대·스트림 충돌(새 연결로 대체), 4422 형식 오류.

## 5. 에이전트 Unix 소켓 (Supervisor 게이트웨이 전용, 0600)

게이트웨이가 `X-NVR-User`, `X-NVR-Roles`를 붙여 전달한다. 자산 ID → 파일 경로 변환은 게이트웨이가 한다.

| 소켓 | 메서드·경로 | 입력 | 결과 |
|---|---|---|---|
| `cam-<id32>.sock` (하이픈 제거 UUID) | GET /status | | `{cameraId, registration, enrollError, jobId, connection, sendState, inputType, sourceRevision, fps, bitrateBps, lastAckMs, keyId(8자 약식), streamId(8자 약식), error, sent, acked, loops, captureBytes, capturePaused, transmission: ENABLED|DISABLED, state, stateVersion, presence: UNKNOWN|PRESENT|GONE, playback:{playing, ended, positionSec, durationSec, loop, sourceRevision}, lastFrameSequence, process, crypto}` |
| | POST /playback | `{action: play|pause|seek|ended, positionSec?, sourceRevision?, durationSec?, loop?}` | 200 `/status`. MP4: pause = 즉시 송신 중단(스트림 종료 `PAUSED`), 재생 중 1초 넘는 위치 차이의 play/seek = 새 스트림(`SEEK`), ended(반복 해제) = `ENDED`. YouTube: 캡처 소켓에 `{"type":"control","action":"pause"|"play"}`를 보내 화면 플레이어를 조작(pause는 송신도 즉시 중단) |
| | POST /presence | `{present: bool}` (시스템 전용) | 200 `/status`. false → 송신 중단 `DISCONNECTED`, true → 같은 위치에서 새 스트림 |
| | WS /events | | 상태가 바뀔 때마다 §1.7 `stream` 이벤트 JSON (게이트웨이 이벤트 허브 전용) |
| | POST /enroll | | 202 `{registration}` |
| | POST /start | `{sourceRevision, type:"MP4", path(자산 디렉터리 기준), loop}` 또는 `{sourceRevision, type:"YOUTUBE", videoId}` | 202 `{jobId, sendState:"STARTING"}`; 미등록 409 `NOT_ENROLLED`, 송신 중 409 `STREAMING`, 경로·videoId 오류 422 `INVALID_INPUT`, 그 외 유형 422 `UNSUPPORTED_SOURCE` |
| | WS /capture | 바이너리 = 브라우저 MediaRecorder WebM(VP8) 청크, 텍스트 = 화면 플레이어 상태 `{"type":"pause"|"resume"|"ended"}` (pause 동안 도착한 청크 폐기, resume = 새 MediaRecorder → 새 인코더·새 스트림) | YOUTUBE 작업에만 1개(없으면 409 `NO_CAPTURE_JOB`, 두 번째 409 `CAPTURE_BUSY`). 메시지 ≤ 8 MiB, 대기열 256청크(초과 시 수신 보류). FFmpeg stdin으로 재인코딩해 P2 송신. 소켓 종료·10초 무입력 → `ENDED`, `error:"SHARE_ENDED (…)"` |
| | POST /stop | `{sourceRevision}` | 200 `{sendState}` (FFmpeg·연결 해제 후) |
| | POST /decommission | | 200 `{status}` (요청 철회 또는 Security 자체 폐기 완료 후 키 삭제) |
| `mgr-<id32>.sock` | (모든 경로) | 역할 `viewer`는 `X-NVR-Manager-Id`가 이 Manager일 때만, `system`은 항상 | 그 외 403 `FORBIDDEN` |
| | GET /status | | §1.6 상태 + `wantConnected`, `error`, `verifier:{pending, pendingBytes, stats}`, 채널별 `delivered, fps, bitrateBps, viewers` |
| | POST /enroll | | 202 `{registration}` |
| | POST /access-request | | 201 `{requestId, status}`; 미등록 409 `NOT_ENROLLED` |
| | POST /connect, /disconnect | | 202 `{wantConnected}` (승인 상태일 때만 자동 접속) |
| | POST /decommission | | 200 `{status}` (연결 해제 후 자체 폐기) |
| | WS /live/{cameraId} | | 검증기가 전달한 fMP4만. 헤더에 `authMs`, `sendAuthMs`, `q` 추가. 채널 목록에 없으면 404 |
| `nvr-ui.sock`, `mgr-<id32>.sock` | POST /stats/reset | (시스템 전용, Reset Demo) | 채널 계수·지연 표본만 0으로. 키·스트림·검증기 상태는 건드리지 않음 |

## 6. v1.1 대시보드 포트·관제·데모

### 6.1 대시보드 포트

| 대시보드 | 주소(기본) | 슬롯 | 데모 계정 | 바인딩 |
|---|---|---|---|---|
| Security | `https://localhost:3000/` | security | `security_admin` | 범위 없음 |
| NVR (관제 포함) | `https://localhost:3100/` | nvr | `nvr_admin` | 범위 없음 |
| Camera N | `https://localhost:{3200+N}/` | camera | `camera_NN` | 그 카메라만 (다른 카메라 403 `FORBIDDEN`) |
| Manager N | `https://localhost:{3300+N}/` | viewer | `manager_NN` | 그 Manager만 |

모두 127.0.0.1에만 바인딩한 HTTPS 리스너이며 같은 게이트웨이 앱을 쓴다. 대시보드가 다른 슬롯의 로그인을 받으면 403 `WRONG_DASHBOARD`.
포트·호스트는 `.env`(`SECURITY_DASHBOARD_PORT`, `NVR_DASHBOARD_PORT`, `CAMERA_DASHBOARD_PORT_BASE`, `MANAGER_DASHBOARD_PORT_BASE`, `DASHBOARD_HOST=localhost|127.0.0.1`)로 바꾼다.
인스턴스가 추가되면 리스너가 열리고, 제거되면 닫히며 그 대시보드의 세션·티켓·창이 함께 정리된다.

| 메서드·경로 | 결과 |
|---|---|
| GET /v1/instance | `{key: console|security|nvr|camera-NN|manager-NN, kind, index, instanceId, name, port, url, slot, demo:{mode, autofill, autoLogin}}` (로그인 전 공개, 비밀 없음) |
| POST /v1/auth/ticket | `{slot, ticket}` → 로그인 응답(§1.1). 데모 모드·자동 로그인에서만. 티켓은 그 대시보드 키에 묶인 1회용 60초 값(서버에는 SHA-256만 저장). 만료·재사용·다른 대시보드 401. 비활성 404 |
| GET /v1/demo/autofill | 헤더 `X-NVR-Autofill: 1`, 루프백·같은 출처 요청만. `DEMO_AUTOFILL=true`일 때 그 대시보드의 데모 계정 `{username, password}`. 그 외 403/404 |

티켓은 URL fragment(`#login-ticket=<token>`)로만 전달되어 서버 요청 줄·로그에 남지 않으며, 화면은 읽는 즉시 주소에서 지운다.

### 6.2 NVR 관제 (nvr 슬롯)

| 메서드·경로 | 입력 | 결과 |
|---|---|---|
| GET /v1/system/overview | | `{monitor:{ts, security, nvr, dashboards[], cameras[], managers[], totals}, settings, topology:{revision, activeJobId, cameraCount, managerCount, removing}, demo, launcher, videos[], events[]}` |
| PUT /v1/system/config | `{cameraCount?, managerCount?, windowLayout?: auto|2x2|3x2|3x3}` | 202 `{changed:true, jobId, windowLayout}` 또는 200 `{changed:false, jobId:null, windowLayout}`. 한도 밖 422. 증가는 기존 인스턴스를 유지하고 새 인스턴스만 만들며, 감소는 가장 큰 번호부터 정상 종료(송신 중지, 세션·권한 회수, 등록 폐기) |
| GET /v1/system/demo | | `{run:{runId, kind: START|STOP|RESET, actor, status: RUNNING|SUCCEEDED|PARTIAL|FAILED, steps:[{name, status: RUNNING|DONE|PARTIAL|FAILED|SKIPPED, detail, startedMs, finishedMs}], instances, windows, startedMs, finishedMs}, busy}` |
| POST /v1/system/demo/start | `{cameraCount?, managerCount?, openWindows?}` | 202 `{runId, kind, status}`; 실행 중 409 `DEMO_BUSY` |
| POST /v1/system/demo/stop, /reset | `{}` | 202. Reset은 요청한 NVR 세션만 남기고 데모 세션·티켓을 무효화 |
| POST /v1/system/launch | `{dashboards?: [key]}` (기본: NVR 제외 전부) | 200 `{windows:{key:{result: OPENED|EXISTING|RELOADED|UNAVAILABLE|FAILED, targetId, service, error}}}` |
| POST /v1/system/arrange | `{layout?}` | 200 `{layout, windows:[…]}`; 창 없음 409 `NO_WINDOWS` |
| GET /v1/system/windows | | `{launcher:{running, available, headless, …}, windows:[{key, targetId, title}]}` |
| POST /v1/system/windows/{key}/close | | 200 `{key, closed}` |
| POST /v1/system/tickets | `{dashboards?: [key]}` | 200 `{windows:{key:{name, url(+#login-ticket=…)}}}` (실행기 없이 NVR 화면이 직접 창을 여는 대체 경로) |
| POST /v1/system/cameras/{id}/{start|pause|resume|stop|reconnect} | `{}` | 200 에이전트 `/status`. pause/resume는 모든 화면에 적용(전역) |
| POST /v1/system/managers/{id}/{connect|disconnect|reconnect} | `{}` | 200 |

데모 모드가 꺼져 있으면 `/v1/system/demo/*`, `/tickets`, `/launch`, `/arrange`, `/windows*`는 404 `DEMO_DISABLED`,
실행기가 없으면 503 `LAUNCHER_UNAVAILABLE`. 구성 변경과 카메라·Manager 조작은 운영 모드에서도 동작한다.

