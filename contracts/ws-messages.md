# WebSocket 메시지 스키마 (결정적 CBOR 배열)

모든 메시지는 RFC 8949 §4.2 결정적 CBOR 배열이며 WebSocket 바이너리 메시지 하나에 하나만 담는다.
필드 순서는 고정이고 개수가 다르거나 비정규 인코딩이거나 8 MiB를 넘으면 거부한다.
표기: `uuid` = 16바이트 bstr, `u64` = 0 ≤ n < 2⁶⁴ 정수, `b32` = 32바이트 bstr, `tstr` = 텍스트.

## /v1/ingest (Camera ↔ NVR)

| 이름 | 방향 | 필드 |
|---|---|---|
| STREAM_OPEN | C→S | `"STREAM_OPEN", v, S:uuid, C:uuid, requestId:uuid` |
| UPKEY | S→C | `"UPKEY", v, S, C, streamID:uuid, u:uuid, K_up:b32, issuedMs:u64` |
| UPKEY_ACK | C→S | `"UPKEY_ACK", v, S, C, streamID, u` |
| (데이터) | C→S | `[U, ctUp:bstr]`, `U = [v, suite, "up", S, C, streamID, u, seq:u64, kind:0|1, captureMs:u64, ptsUs:u64, durationUs:u64]` |
| UPACK | S→C | `"UPACK", v, S, C, streamID, seq, rxMs` |
| REKEY_UP | C→S | `"REKEY_UP", v, S, C, streamID` |
| STREAM_CLOSE | C→S | `"STREAM_CLOSE", v, S, C, streamID, reason:tstr` — reason(≤64자): `LOOP`(반복의 다음 회차), `ENDED`, `STOPPED`, v1.1 `PAUSED`, `SEEK`, `DISCONNECTED`. `LOOP` 외에는 NVR이 채널을 초기화하고 `CHANNEL_RESET`을 보낸다. 다음 송신은 항상 새 `STREAM_OPEN`(새 streamID·K_up·seq 0) |
| STATUS | C→S | `"STATUS", v, S, C, inputType:tstr, sendState:tstr` |
| ERROR | 양방향 | `"ERROR", v, code:tstr, message:tstr` |

## /v1/view (NVR ↔ Manager)

| 이름 | 방향 | 필드 |
|---|---|---|
| HELLO | M→S | `"HELLO", v, suite, S, M, r:b32` |
| BOOT | S→M | `"BOOT", v, suite, S, M, r, version:u64, g:u64, K_view:b32, e:uuid, T0:u64, Δ:u64, d:u64, L:u64, A0:b32, u:u64, a_u:b32, qFloor:u64, issuedNs:u64` |
| KEY_ACK | M→S | `"KEY_ACK", S, M, g, e, version, r` |
| CHANNELS | S→M | `"CHANNELS", v, S, version, [[C:uuid, streamID:uuid|h''], …]` |
| DATA | S→M | `"DATA", H, ct:bstr, τ:b32`, `H = [v, suite, "view", S, C, streamID, g, e, i, q, seq, kind, captureMs, sendNs, ptsUs, durationUs]` |
| DISCLOSE | S→M | `"DISCLOSE", v, S, e, i:u64, a_i:b32` |
| REKEY | S→M | `"REKEY", v, S, M, reason:tstr` → Manager는 새 r로 HELLO |
| CHANNEL_RESET | S→M | `"CHANNEL_RESET", v, S, C, streamID` — 재접속·입력 변경·중지 시. Manager는 C의 미인증 대기열·재생 버퍼 폐기. `STREAM_CLOSE` 사유 `LOOP` 다음 스트림에는 보내지 않음 |
| INIT_REQ | M→S | `"INIT_REQ", v, S, M, C` |
| CHAIN_ALERT | M→S | `"CHAIN_ALERT", v, S, M, e, i` |
| PAUSE | S→M | `"PAUSE", v, S, reason:tstr` |
| ERROR | 양방향 | `"ERROR", v, code:tstr, message:tstr` |

## 도메인 분리 문자열

| 문자열 | 용도 |
|---|---|
| `NVR/chain/v2` | F_e |
| `NVR/TESLA/mac/v2` | Kmac_i 유도 |
| `NVR/media/v2` | τ 입력 |
| `NVR/enroll/v2` | HPKE info |
| `NVR/enroll/proof/v2` | 소유 증명 서명 입력 |

## 대시보드 라이브 소켓 (게이트웨이 → 브라우저, CBOR 아님)

`WSS /v1/ui/live/{cameraId}?view=nvr|manager`의 바이너리 메시지 하나 = `uint32be(headerLen) ‖ JSON header ‖ fMP4`.
검증(NVR: P2 GCM, Manager: TESLA 안전성·체인·HMAC·GCM)을 통과한 조각만 실린다. 키·nonce·태그는 싣지 않는다.

| 필드 | 대상 | 의미 |
|---|---|---|
| `kind` | 모두 | `init` 또는 `media` |
| `streamId`, `seq` | 모두 | 전체 UUID 문자열, 스트림 내 일련번호 |
| `captureMs`, `ptsUs`, `durationUs` | 모두 | 조각 첫 프레임의 Camera 캡처 시각(벽시계 ms), 스트림 내 PTS, 길이 |
| `verifiedMs` | 모두 | 검증 완료 시각 |
| `codec` | init | `avc1.…` 코덱 문자열 |
| `frames` | media | 조각의 프레임 수(표시율 분모) |
| `authMs`, `sendAuthMs`, `q` | manager | 수신→인증, NVR sendNs→인증(ms), P4 nonce 계수 |

브라우저 → 게이트웨이 텍스트 `{type:"display", samples:[ms…]}`는 표시 지연 계측값뿐이다.

## 탭 캡처 소켓 (브라우저 → 게이트웨이 → Camera 에이전트)

`WSS /v1/ui/cameras/{id}/capture`: 첫 텍스트 `{"captureId": "…"}`(1회용), 이후 MediaRecorder `video/webm;codecs=vp8` 100 ms 청크 바이너리만.
게이트웨이는 captureId를 검사한 뒤 에이전트 `WS /capture`로 바이너리만 중계한다(captureId는 에이전트에 전달하지 않음).
종료 코드: 4403 거부(미승인·만료·다른 카메라·다른 세션·이미 사용됨), 1011 에이전트 연결 실패.

고정 시험 벡터: `contracts/vectors/protocol_vectors.json`(생성: `uv run python scripts/gen_vectors.py`, 검증: `tests/unit/test_vectors.py`), `contracts/vectors/hpke_rfc9180_base_x25519_sha256_aes256gcm.json`(RFC 9180 공식).
