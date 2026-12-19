# Secure NVR 보안 설계와 암호 프로토콜

PRD v2.1 §5(P1~P5)의 구현 명세다. 영상별 전자서명은 사용하지 않는다. 모든 암호 연산은 pyca/cryptography 51.0.1(내장 OpenSSL 4.1.1)을 호출하며 자체 구현하지 않는다. TLS는 Python 3.12 `ssl`(내장 OpenSSL 3.5.10)이 처리한다.

## 1. 위협 모델

| 대상 | 방어 | 범위 밖 |
|---|---|---|
| 네트워크 변조·재전송 | mTLS(TLS 1.3) + P2 AES-GCM + P4 HMAC·GCM, seq/q 단조 증가, 봉투 중복 제거 | |
| 미등록 단말 | 일회용 토큰 + 보안 승인자 검토 + CA 고정 + mTLS 역할·ID·폐기 검사 | |
| 권한 회수된 사용자 | 회수 시 시청 키 세대 g 증가, 회수 연결 종료, 새 키를 남은 구성원에게만 전달 | 이미 전달된 키·평문의 소급 회수 |
| 시청 키를 가진 악성 Manager | TESLA: 공개 전 Kmac_i를 모르므로 유효한 τ 위조 불가, 공개 후 도착분은 안전성 검사로 거부 | 승인 사용자 간 평문 재배포 |
| 브라우저 | 키·개인키를 JavaScript에 전달하지 않음. 검증된 fMP4만 세션에 묶인 WSS로 전달 | 화면 녹화 |
| Camera 입력(MP4·YouTube) | 업로드 크기 제한·컨테이너·전체 패킷 검사, URL 형식만 검사(서버는 외부 요청 안 함), 탭 공유는 사용자 승인 + Capture Handle + 1회용 captureId (§10) | 공유된 탭 화면 내용의 진위 |
| 로컬 호스트 | 0700 디렉터리·0600 소켓/파일, Keychain | macOS 관리자 권한 탈취, CA/NVR 침해, 동일 OS 계정 프로세스 간 격리 |

## 2. 기본 요소

| 용도 | 알고리즘 | 키 길이 | 비고 |
|---|---|---|---|
| CA 서명 | ECDSA P-256 / SHA-256 | 256 | Chrome 호환(UI 체인). 키는 Keychain |
| 주체 인증서 키 | Ed25519 | 256 | Security·NVR·Camera·Manager. 영상 서명용 키는 발급하지 않음 |
| UI 서버 인증서 | ECDSA P-256 | 256 | 127.0.0.1/localhost SAN |
| 키 전달 | HPKE Base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM | | RFC 9180, 공식 벡터 시험 |
| 수집·시청 암호화 | AES-256-GCM, 96비트 nonce, 128비트 태그 | 256 | 키는 `os.urandom(32)` (CSPRNG) |
| TESLA 체인 | SHA-256 | 256 | F_e, 도메인 분리 |
| TESLA MAC | HMAC-SHA-256 | 256 | 상수 시간 비교 `hmac.compare_digest` |
| 인코딩 | 결정적 CBOR 배열(RFC 8949 §4.2) | | 재인코딩 일치 검사로 비정규 입력 거부 |

공통 상수: `v = 2`, `suite = 2`, UUID는 16바이트 바이트열, g는 uint64, seq·q는 0부터 uint64, `kind`: init=0 / media=1. 메시지 최대 8 MiB.

## 3. P1 등록과 인증서

```text
(1) Agent → Security:9443  POST /v1/enrollment-requests {role, principalId, requestId, pollSecretHash=SHA256(pollSecret)}
(2) 보안 승인자 Security 화면에서 검토 → APPROVE
    token ← CSPRNG 256bit, DB에는 SHA256(token)만, 역할·ID 결합, 유효 10분
(3) Agent → GET /v1/enrollment-requests/{requestId}  (X-Poll-Secret) → token 1회 수령
(4) Agent: (skE, pkE) ← X25519.generate()
    Agent → POST /v1/enrollments {token, principalId, role, requestId, ephemeralPublicKey=pkE}
(5) Security: 토큰 원자적 소비(UPDATE … WHERE consumed_at IS NULL AND expires_at > now)
    (skX, pkX) ← Ed25519.generate();  cert ← X.509(pkX, role, ID, serial, 7일, SAN)
    info = enc(["NVR/enroll/v2", requestId])
    aad  = enc([principalId, role, fingerprint(cert)])
    sealed = HPKE.SealBase(pkE, info, aad, PKCS8(skX));  skX 참조 즉시 폐기
    challenge ← CSPRNG 256bit (DB에는 해시)
    → {certificatePem, caPem, sealedKey, challenge}
(6) Agent: skX = HPKE.OpenBase(skE, info, aad, sealed); pub(skX) == cert.pub 확인
    CA 지문 고정값과 caPem 일치 확인 → Keychain 임시 항목(`<role>:<id>#staged`)에 저장 → skE 폐기
    sig = Ed25519.Sign(skX, enc(["NVR/enroll/proof/v2", requestId, principalId, role, fpBytes, challenge]))
    → POST /v1/enrollments/{requestId}/proof {signature, challenge}  (challenge는 해시만 저장되므로 원문을 되돌려 보냄)
    성공 시 임시 항목을 정식 항목으로 승격. 응답 유실 시 임시 신원으로 mTLS `GET /v1/principals/self`를 호출해 승격/폐기 결정
(7) Security: 서명 검증 → 인증서 ACTIVE. 실패·만료 시 인증서 폐기 후 재발급 필요
```

- 인증서 주체: `CN=<role>:<uuid>`, SAN URI `urn:securenvr:<role>:<uuid>`. NVR·Security 인증서는 `DNS:localhost`, `IP:127.0.0.1` 추가, EKU serverAuth+clientAuth.
- 등록부는 인증서·공개키 지문·발급 이력만 보존한다. 중앙 발급자는 생성 시 개인키를 볼 수 있으므로 발급자에 대한 절대적 부인방지는 보장하지 않는다.
- **mTLS**: TLS 1.3 최소, 세션 티켓 0개(`num_tickets=0`), Python `ssl`은 0-RTT(early data)를 지원하지 않는다. OpenSSL이 체인·만료를 검사하고, 애플리케이션이 역할·ID(SAN URI)·폐기 여부(활성 serial 목록)·대상 NVR을 검사한다. 서버 측(Security 9444)은 요청마다 serial·지문·주체 상태를 등록부에서 다시 확인하므로 폐기가 keep-alive 연결에도 즉시 적용된다. 클라이언트 측은 모든 서버 인증서가 같은 `IP:127.0.0.1` SAN을 가지므로 호스트명 검증만으로는 Security와 NVR을 구분할 수 없다. 따라서 `nvrproto.tlsclient.PinnedConnector`가 새 TLS 연결마다 요청을 보내기 전에 기대 역할·ID의 SAN URI를 확인한다.
- **갱신**: 만료 24시간 전 또는 Security 화면 `갱신 요청` 시 에이전트가 현재 인증서 mTLS로 `/v1/certificates/renew`를 호출(HPKE 봉인 절차 동일, 새 키쌍). 이전 인증서는 SUPERSEDED.
- **폐기**: Security 화면 또는 자진 폐기 → outbox `CERT_REVOKED` → NVR이 해당 serial의 연결을 즉시 종료.
- TLS 개인키 적재: Keychain의 PKCS#8을 무작위 비밀번호로 암호화한 임시 PEM(0600, 0700 디렉터리)으로 `load_cert_chain` 후 즉시 삭제. 평문 개인키 파일은 생성하지 않는다.

## 4. P2 수집

```text
Camera → NVR  ["STREAM_OPEN", v, S, C, requestId]
NVR  → Camera ["UPKEY", v, S, C, streamID, u, K_up, issuedMs]     # K_up ← CSPRNG 32B, u ← UUID
Camera → NVR  ["UPKEY_ACK", v, S, C, streamID, u]                 # 이후에만 송출
U       = [v, suite, "up", S, C, streamID, u, seq, kind, captureMs, ptsUs, durationUs]
nonceUp = 0x00000001 ‖ uint64be(seq)
ctUp    = AES-256-GCM.Seal(K_up, nonceUp, fragment, enc(U))
Camera → NVR  enc([U, ctUp])
NVR  → Camera ["UPACK", v, S, C, streamID, seq, rxMs]
```

NVR 검사 순서: 메시지 크기 → CBOR 정규성 → 필드 개수·형식 → `S`=자신, `C`=mTLS 피어 ID, `streamID`=활성 스트림, `u`=활성 키 → `seq`가 이전보다 큼 → `kind` init은 seq 0 → `captureMs`가 현재±10초 → GCM 태그 검증. 실패 조각은 디코더·P4로 전달하지 않고 `tagFailures`/`rejects`를 증가시킨다. 키는 1시간 또는 2²⁰회 암호화 전에 `REKEY_UP`으로 교체(새 u, nonce 공간 분리). 재접속·반복·입력 변경마다 새 streamID·K_up.

## 5. P3 TESLA 초기 설정

### 5.1 매개변수

| 항목 | 값 |
|---|---|
| Δ | 50,000,000 ns |
| d | 2 |
| L | 72,000 (1시간) |
| 안전 여유 | 1 ms |
| 검증 전 대기 한도 | 500 ms, 채널당 8건, Manager당 32 MiB |

### 5.2 체인

```text
η ← CSPRNG 256bit                         # 세대 e(UUID)마다 독립, 메모리에만
F_e(x)  = SHA256(enc(["NVR/chain/v2", S, e, x]))
a_(L+1) = η ;  a_i = F_e(a_(i+1))  (i = L … 0) ;  A0 = a_0
Kmac_i  = HMAC-SHA256(key=a_i, enc(["NVR/TESLA/mac/v2", S, e, i]))
i(t) = 1 + floor((t − T0)/Δ) ; B_i = T0 + (i−1)Δ ; D_i = B_i + dΔ ; j(t) = min(L, max(0, i(t) − d))
```

- 체인 배열(약 2.2 MiB)은 `bytearray`로 NVR 메모리에만 존재. 미래 값·현재 송신 값·시드·배열은 NVR 밖으로 나가지 않는다.
- 공개 함수 `disclose(i, now)`는 `now ≥ D_i`가 아니면 예외를 발생시키며 BOOT·DISCLOSE·상태 API 모두 이 함수만 사용한다(조기 공개 방지 단일 경로).

### 5.3 BOOT

```text
M → S ["HELLO", v, suite, S, M, r]                                         # r ← CSPRNG 32B
S → M ["BOOT", v, suite, S, M, r, version, g, K_view[g], e, T0, Δ, d, L, A0, u, a_u, qFloor, issuedNs]
M → S ["KEY_ACK", S, M, g, e, version, r]
```

Manager 검사: S=NVR 인증서 ID=승인 대상, M=자신, r 일치, version ≥ 승인 버전, 0 ≤ issuedNs ≤ now ≤ issuedNs+2s, (Δ,d,L) = 고정 설정, 0 ≤ u ≤ j(issuedNs), `F_e^u(a_u) = A0`(첫 연결, 스레드에서 최대 L회), 같은 세대 기존 체크포인트가 있으면 그 사이만 확인. 통과 후 KEY_ACK. NVR은 KEY_ACK 후 각 카메라의 최신 init을 새 q·현재 주기로 재봉인해 보낸다. 과거 미디어는 재전송하지 않는다.

## 6. P4 영상 송신과 지연 인증

```text
sendNs = monotonic_ns(); i = i(sendNs); q ← 전역 원자 카운터(K_view[g]당)
H  = [v, suite, "view", S, C, streamID, g, e, i, q, seq, kind, captureMs, sendNs, ptsUs, durationUs]
ct = AES-256-GCM.Seal(K_view[g], 0x00000002 ‖ uint64be(q), fragment, enc(H))     # 태그 포함
τ  = HMAC-SHA256(Kmac_i, enc(["NVR/media/v2", H, ct]))
S → M ["DATA", H, ct, τ]          # WebSocket 바이너리 메시지 하나에 봉투 하나
S → M ["DISCLOSE", v, S, e, i, a_i]   # 독립 타이머, D_i 이후 최초 실행 시, 영상 없어도
```

- 큐 등록 직전 `i(now) ≠ i`이면 봉투를 폐기하고 새 q로 재봉인한다(q는 되돌리지 않음).
- 봉투는 한 번 만들어 모든 활성 구독자에게 복제한다. 구독자별 송신 작업은 제어 메시지(DISCLOSE/BOOT/REKEY)를 우선 처리하고, 마감 D_i가 지난 데이터는 보내지 않는다.
- 타이머가 늦으면 공개 가능한 최신 값 하나만 보내고 수신자가 누락값을 복원한다.

### 6.1 Manager 검증 순서

1. **도착 시각 고정**: WebSocket 메시지 전체 수신 직후 `t_rx = monotonic_ns()`.
2. **헤더 검사**: 형식·길이, `S`, `C ∈ CHANNELS`, 활성 g·e, `q ≥ qFloor`, `1 ≤ i ≤ L`, `B_i ≤ sendNs < B_i + Δ`, `sendNs ≤ t_rx`.
3. **안전성 검사**: `t_rx + 1ms < D_i` 그리고 체크포인트 인덱스 `u < i`. 실패 시 즉시 폐기.
4. **대기**: 원본 바이트·t_rx 불변 보관, 완전 동일 봉투만 중복 제거, 한도 초과 시 오래된 항목 폐기. 인증 전 재생하지 않는다.
5. **공개값 검사**: `u < k ≤ L`, `k − u ≤ 32`이면 `F_e^(k−u)(a_k) = a_u`. 32 초과는 대기열 폐기 후 BOOT 재동기화. 잘못된 값은 무시하고 상태를 갱신하지 않는다. 유효 값이 `D_k` 이전에 관찰되면 세대 중단 + `CHAIN_ALERT`.
6. **누락 복구·HMAC**: `a_i = F_e^(k−i)(a_k)`, 채널별 seq 순서로 Kmac_i 유도, τ 상수 시간 비교. 성공 시에만 GCM.Open.
7. **재생 확정**: 권한·세대 재확인, 채널별 q 증가·seq 증가·init(streamID) 일치. 500ms 초과 항목 폐기, 연속 실패 3회 재동기화.

**보안 속성**: 그룹 AES 키를 가진 Manager도 공개 전 Kmac_i를 모르면 유효한 τ를 만들 수 없다. 공개 후에는 누구나 MAC을 만들 수 있으므로 수신 마감 검사가 필수다. 실시간 수신자 관점의 출처 인증이며 사후 제3자 검증·부인방지는 제공하지 않는다.

## 7. P5 키 교체와 장애 복구

| 사건 | 구현 |
|---|---|
| 주기 교체 | K_up·K_view 각각 1시간 또는 2²⁰회 암호화 전(여유 1,024회)에 교체. 카운터는 새 키에서만 0부터 |
| 승인 추가·회수 | 발행 일시 중지 → 이전 g 송신 큐 비움 → 회수 연결 종료 → g+1, 새 K_view → 유효 구성원에게 REKEY → HELLO/BOOT/KEY_ACK → 새 init으로 재개. 3초 미응답 연결 종료. 이전 키 복귀 없음 |
| 회수 완료 | 새 세대 전환과 회수 연결 종료 확인 후 NVR → Security `applied` 보고 → Security 화면 `회수 완료` |
| 승인 서버 단절 | 5초마다 `GET /v1/internal/grants`로 임대 갱신. 15초 초과 시 DATA 발행·신규 BOOT 중단(PAUSE 통지). 복구 시 동기화 후 g+1로 재개 |
| 정상 체인 만료 | T0+LΔ 10초 전(≥5초 전 요건) 다음 세대 체인을 별도 스레드에서 생성, REKEY(CHAIN_NEXT)로 다음 세대 BOOT 선전달, 전환 시점에만 활성화. 구 체인 공개 타이머는 D_L까지 유지 |
| 재기동·조기 공개·절전 | 대기열 폐기, 새 e·T0·g·A0. 재기동 시 수집 키도 새로 발급(연결별 키이므로 자동) |
| 회수·임대 만료 | Manager는 해당 g의 미인증 대기열·재생 버퍼 폐기 |
| Camera 재접속·입력 변경·중지 | 새 K_up·streamID, `CHANNEL_RESET` 통지(Manager는 해당 채널 미인증 대기열 폐기) 후 init부터 |
| MP4 반복 | 새 K_up·streamID·init. 같은 입력의 연속이므로 `CHANNEL_RESET` 없음: 이전 스트림 마지막 조각도 공개값으로 인증된 뒤 q 순서대로 재생되고, 새 init부터 새 스트림 |

NVR은 마지막 권한 버전, 시청 키 세대 g, 사용한 체인 세대 e 목록을 `nvr.db`에 저장하고 재기동 시 g를 증가시켜 재사용하지 않는다. 시드·체인 배열·AES 키는 디스크에 쓰지 않는다.

## 8. 비밀 취급 규칙

| 비밀 | 저장 위치 | 노출 금지 대상 |
|---|---|---|
| CA·주체 개인키 | Keychain(`com.securenvr`) | DB, 로그, 화면, API, 디스크 평문 |
| 등록 토큰 | DB에는 SHA-256 해시 | 로그, 화면 |
| K_up, K_view, η, 체인 배열, a_i(공개 전) | 프로세스 메모리(`SecretBytes`, repr 마스킹) | 로그, 화면, 상태 API, 디스크 |
| 평문 영상 조각 | 메모리 | 디스크, HTTP 캐시(`Cache-Control: no-store`) |
| 비밀번호 | scrypt 해시, 초기 값은 `var/secrets/credentials.txt`(0600) | 로그, 화면(신규 시청자 비밀번호는 실험 운영자에게 1회 표시) |

화면·상태 API에는 키 **식별자**(u, g, e의 UUID/번호)와 공개된 정보(A0 지문 등)만 표시한다. 로그 필터는 모든 bytes 인자와 `SecretBytes`를 `<bytes:N>`/`<redacted>`로 치환한다. 비밀 스캔 시험(AT-02, AT-15)이 로그·DB·상태 API에서 시험 키 원문(hex/base64)을 검색한다.

## 9. 웹 보안

- 세션 쿠키 `__Host-nvr-<slot>`: Secure, HttpOnly, SameSite=Strict, Path=/. 슬롯은 security/nvr/camera/lab/viewer.
- 상태 변경 요청: `X-CSRF-Token`(세션별) + `Idempotency-Key` 필수. 같은 주체·경로·키에 다른 본문이면 409.
- WebSocket·SSE: Origin(`https://127.0.0.1:8443`, `https://localhost:8443`)과 세션 검사.
- 응답 헤더: CSP(`default-src 'self'`, 재생 탭만 YouTube 프레임·스크립트 허용), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: DENY`. HSTS는 보내지 않는다. 브라우저가 HSTS를 호스트 단위로 적용해 localhost의 다른 포트와 다른 개발 서버까지 HTTPS로 강제하기 때문이다.
- 오류 본문: `{code, message, requestId, retryable}`만 포함.
- TLS 검증을 끄는 옵션, 시스템 전역 신뢰 자동 변경, 운영 코드의 검증 생략 옵션은 두지 않는다.
- E2E 시험 브라우저와 AT-23에서 운영자가 쓰는 Chrome(`make e2e-at23`)은 임시 프로필에서 UI 인증서의 공개키 하나만 `--ignore-certificate-errors-spki-list`로 고정한다. 시스템·브라우저 전역 신뢰는 바꾸지 않으며, 시험 API 클라이언트는 `var/pki/ca.pem`만 신뢰해 검증한다.
- Chrome은 시크릿(off-the-record) 프로필의 탭 사이에서 Capture Handle을 노출하지 않는다. 시크릿 창에서는 올바른 재생 탭도 `WRONG_TAB`으로 거부되며(안전한 방향), 화면에 일반 창을 쓰라고 안내한다.

## 10. Camera 입력과 탭 캡처

| 입력 | 검사 |
|---|---|
| MP4 업로드 | 1 GiB 제한(초과 413). ffprobe로 MP4 계열 컨테이너·영상 트랙 확인 → FFmpeg `-xerror`로 영상 패킷 전체 읽기(잘림·손상 패킷 거부) → 첫 프레임 실제 디코드. 모든 FFmpeg 호출은 `-protocol_whitelist file`(캡처 입력은 `pipe`)이라 파일 안의 참조로 네트워크·다른 파일에 접근할 수 없다. 실패 시 422 `INVALID_MEDIA`이며 기존 입력과 송신은 그대로다 |
| YouTube URL | `youtube.com`·`www.`·`m.`의 `watch?v=`·`/live/`, `youtu.be/` 형식과 11자 영상 ID만 허용. 사용자 정보·포트 포함 URL 거부. 서버는 URL을 가져오지 않고 영상 ID만 저장한다(AT-13: 외부 요청 0건) |
| 재생 탭 | 공식 IFrame Player만 표시하는 전용 경로 `/player/{cameraId}?h=<handle>`. 이 경로에만 YouTube 스크립트·프레임 CSP를 허용하고 대시보드 데이터는 싣지 않는다 |
| 탭 공유 | 사용자 클릭으로 `getDisplayMedia`(탭만, 자기 탭 제외) → `displaySurface == "browser"` 확인 → Capture Handle이 같은 Origin이고 이 카메라·세션의 handle인지 확인(공유 중 handle이 바뀌면 즉시 중단). 미리보기를 확인한 뒤에만 송신 시작 |
| captureId | `capture-sessions`가 발급하는 256비트 무작위 값(서버에는 SHA-256만). 카메라·계정·세션·revision에 묶이고 10분 유효, DB에 저장하지 않음. 수락된 start 1회와 캡처 소켓 1회에만 쓰이며 공유 종료·중지·입력 변경·재발급 시 폐기된다. 에이전트에는 전달하지 않는다 |

탭 캡처 영상은 MP4와 같은 FFmpeg 재인코딩 → P2 → NVR → P4 경로를 지난다. Capture Handle은 공유 대상 탭을 식별할 뿐 화면 내용의 진위를 보증하지 않는다.

## 11. v1.1 대시보드 분리·데모 모드

### 11.1 세션 격리 (localhost 쿠키는 포트끼리 공유된다)

- 대시보드 포트(3000, 3100, 3200+N, 3300+N)의 쿠키는 `__Host-nvr-i-<대시보드 키>`이고 세션 레코드에 그 키가 들어 있다. 게이트웨이는 요청이 들어온
  포트의 대시보드 키로 쿠키 이름을 고르고, 세션의 대시보드 키가 같을 때만 받아들인다. 같은 브라우저에서 Camera 01·02를 동시에 써도 서로 덮어쓰지
  않으며, 다른 포트의 쿠키 값을 옮겨 와도 거부된다(시험 4). 포트 번호만으로 격리하지 않는다.
- Origin 검사는 대시보드마다 자기 출처(`https://localhost:<port>`, `https://127.0.0.1:<port>`)만 허용한다. CSRF·멱등 키·역할 검사는 그대로다.
- 계정 범위: `camera_NN` 세션은 Camera NN의 API·라이브·화면 연결만(다른 카메라 403), `manager_NN`은 자기 Manager만 쓴다.

### 11.2 데모 계정·자동 로그인

| 항목 | 규칙 |
|---|---|
| 데모 계정 | `security_admin`, `nvr_admin`, `camera_NN`, `manager_NN`. 무작위 비밀번호(`secrets.token_urlsafe`), DB에는 scrypt 해시, 원문은 0600 `var/secrets/demo-credentials.json`(git 제외). 소스·`.env`·로그·화면·URL에 없음 |
| 자동 로그인 티켓 | 256비트 무작위, 서버에는 SHA-256만, 60초, 1회용, 발급한 대시보드 키에만 유효. 발급 전에 데모 계정 비밀번호를 scrypt로 실제 검증한다. URL **fragment**(`#login-ticket=`)로 전달하므로 HTTP 요청 줄·서버 로그·Referer에 남지 않고, 화면이 즉시 주소에서 지운다. 시험 4: 재사용 거부, 로그 파일에 티켓 없음 |
| 자동 입력 | 데모 모드에서 `DEMO_AUTOFILL` 기본 켜짐. `false`로 끌 수 있다. 루프백 클라이언트, `X-NVR-Autofill: 1`, `Sec-Fetch-Site: same-origin`인 그 대시보드 자신의 요청에만 그 대시보드 계정을 준다. 브라우저 메모리에만 있고 콘솔에 출력하지 않는다. 같은 컴퓨터의 다른 로컬 프로그램이 이 경로로 데모 비밀번호를 얻을 수 있으므로 공유 컴퓨터에서는 끈다 |
| 데모 자동 승인 | `DEMO_AUTO_APPROVE=true`(기본)일 때 오케스트레이터가 Security API로 등록·시청 요청을 승인한다. 승인 주체·사유("데모 자동 승인")가 감사 기록에 남는다. 승인 절차(P1 토큰·HPKE·소유 증명, 권한 버전·키 교체)는 생략하지 않는다 |
| 운영 모드 | `DEMO_MODE=false`(`.env.example` 기본, `make dev`)이면 데모 계정 전부 비활성·세션 회수, 티켓·자동 입력 404, 데모·실행기 API 404 `DEMO_DISABLED`, 실행기 없음(시험 11) |
| 로컬 한정 | `DASHBOARD_HOST`는 `localhost`·`127.0.0.1`만 허용하고 모든 리스너는 127.0.0.1에 바인딩한다 |

### 11.3 창 실행기

- 전용 Chrome을 임시 프로필로 띄우고 `--remote-debugging-pipe`로 제어한다. 디버깅 TCP 포트가 없어서 다른 프로세스·웹 페이지가 접근할 수 없다.
- 호출은 NVR 세션(역할·Origin·CSRF·멱등 키)만 가능하다. 요청은 대시보드 키만 담고, 열 주소는 레지스트리가 만든 `https://<DASHBOARD_HOST>:<등록된 포트>/`뿐이다.
  셸을 쓰지 않으며(Chrome 실행 파일 경로는 `.env`의 `DEMO_BROWSER`, 인자는 고정 배열) 클라이언트가 준 URL·인자·명령을 실행하지 않는다.
- TLS: 이 Chrome은 UI 인증서 공개키 하나만 `--ignore-certificate-errors-spki-list`로 고정한다(E2E 시험 브라우저와 같은 방식). 시스템·브라우저 전역 신뢰는 바꾸지 않는다.

### 11.4 일시 정지·재개와 암호 상태

프로토콜 설계는 바꾸지 않았다. 일시 정지·탐색·화면 닫힘은 기존 `STREAM_CLOSE`(사유 `PAUSED`·`SEEK`·`DISCONNECTED`)로 스트림을 끝내고,
재개는 기존 `STREAM_OPEN`으로 새 스트림을 연다.

- 새 스트림마다 새 streamID·새 K_up(UPKEY)·seq 0이므로 nonce `0x00000001‖seq`가 같은 키로 반복되지 않는다. 같은 키에서 계수를 되돌리지 않는다.
  시험 5·6에서 재개 전후 keyId·streamID가 달랐고 NVR 태그 실패·거부는 0이었다.
- 정지 중에는 봉인·전송·NVR 재암호화가 없다. 송신 작업은 즉시 취소되고 대기 조각은 버려지며, NVR은 채널을 초기화하고 `CHANNEL_RESET`을 보낸다.
  TESLA 체인 구간·키 공개, 시청 세션, 임대는 계속 진행한다(시험 5: 정지 3초 동안 60구간 진행, Manager 공개 대기 0). 공개된 키는 이후 구간에 쓰이지 않는다.
- Manager에는 지금까지와 같이 공개된 체인 값만 간다. 미공개 TESLA 키와 체인 시드는 NVR 메모리를 떠나지 않는다.
- Reset Demo는 시청 키 세대를 올리고(g+1, 기존 P5 절차) 데모 세션·티켓을 지운다. 영구 계정·등록·인증서·Keychain 키는 지우지 않는다.

### 11.5 이벤트·관제 화면

이벤트 로그와 `stream` 이벤트에는 상태·ID·계수·사유만 있고 키·nonce·평문·비밀번호·티켓은 없다. 로그인 실패 기록에는 입력된 사용자 이름
(인쇄 가능한 문자만, 64자 이하)이 남고 비밀번호는 남지 않는다.
