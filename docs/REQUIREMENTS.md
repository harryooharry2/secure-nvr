# 요구사항 분석 (PRD v2.1 → 구현 추적표)

기준 문서: `PRD.md` (Secure NVR v2.1, 2026-12-18). 이 문서는 PRD의 요구사항을 ID 단위로 분해하고 구현 위치·시험과 연결한다.
구현 상태는 `TASKS.md`, 시험 결과는 `TEST_REPORT.md`에서 관리한다.

## 1. 범위 요약

| 구분 | 내용 |
|---|---|
| 실행 단위 | Security Server 1, NVR Server 1, Supervisor 1(UI 게이트웨이 포함), Camera 에이전트 N(1~8, 기본 3), Manager 에이전트 M(1~8, 기본 2) |
| 화면 | `/camera`(UI-01), `/nvr`(UI-02), `/manager`(UI-03), `/security`(UI-04), YouTube 전용 재생 탭 `/player/:cameraId` |
| 영상 | 무음 H.264 yuv420p 720p 15fps, 1.5 Mbps/대, fMP4 200ms 조각(GOP 3), 해시 주기 Δ=50ms, 공개 지연 d=2 |
| 보안 | P1 등록(X.509 Ed25519, HPKE 봉인), mTLS(TLS 1.3, 0-RTT 없음), P2 수집(AES-256-GCM), P3 승인·BOOT, P4 TESLA(HMAC-SHA-256 + 지연 공개), P5 키 교체 |
| 제외 | 장기 녹화, 웹캠/RTSP/ONVIF, 외부망, 오디오, 다중 NVR, 화면 녹화 방지, **영상별 전자서명** |

## 2. 기능 요구사항

| ID | 요구사항 (요약) | 구현 위치 | 시험 |
|---|---|---|---|
| G-01 | 3대·2명 생성, 서로 다른 영상, NVR 3채널 실시간 | supervisor/topology, camera_agent, nvr_server | AT-01, AT-03 |
| G-02 | 첫 Manager만 승인 → 첫 화면에서만 3채널 재생 | security_server grants, nvr_server publisher | AT-05 |
| G-03 | 두 번째 Manager 중간 합류 → 현재 주기부터 재생 | publisher(BOOT), verifier | AT-06, AT-15 |
| G-04 | 회수 후 이전 키로 이후 영상 복호 불가 | publisher rekey(g 증가) | AT-06 |
| G-05 | 검증 통과 영상만 표시, 원본 직접 재생 금지 | verifier, LivePlayer | AT-07, AT-18 |
| UI-01 | Camera: 카메라 선택, 등록 요청, MP4/YouTube 단일 선택, 미리보기, 시작/중지, 입력 변경, 상태(FPS·전송률·ACK·키 ID) | web/ui/src/pages/CameraPage.tsx | AT-19~22 |
| UI-02 | NVR: 서버 등록, 1·4·9 분할, 확대, 재연결, 키 교체, 채널 상태, Manager 수, 체인 주기·잔여량 | NvrPage.tsx, nvr_server/ui_api.py | AT-03, AT-11 |
| UI-03 | Manager: 실험 환경(Camera/Manager 수 적용), 시청(로그인·등록·NVR 연결·전체/확대·채널별 검증 상태) | ManagerPage.tsx, manager_agent | AT-01, AT-05 |
| UI-04 | Security: 등록 검토, Manager별 대상 NVR 지정·승인·거절·회수, 인증서 갱신·폐기, 알림 버전·ACK·재시도, 감사 검색 | SecurityPage.tsx, security_server/ui_api.py | AT-02, AT-10 |
| R-01 | 수량 변경: 실험 운영자 권한, 차이·대상 ID 미리 표시, 신규 UUID·독립 자격증명, 자동 승인 금지, 감소 시 ID 선택, 회수·키 교체 후 종료, 재시도 중복 방지, 부분 실패 표시 | supervisor/topology.py | AT-01 |
| R-02 | 계정 분리(5개 역할), API에서도 권한 검사, Secure·HttpOnly·SameSite=Strict 쿠키, CSRF, WS Origin·세션 검사 | supervisor/auth.py, gateway.py | AT-13, RBAC 시험 |
| FR-00 | 입력 소스 라디오 2개(기본 MP4), 자동 송신 금지, 상태 전이 UNCONFIGURED→PREPARING→READY→STARTING→STREAMING, 입력 변경 확인 대화상자 | CameraPage.tsx, camera_agent/pipeline.py | AT-19, AT-21 |
| FR-01 | MP4 1 GiB 제한, ffprobe 검사, 무작위 파일명, 웹 루트 밖 저장, FFmpeg 인자 배열·프로토콜 제한, 1배속, GOP3 fMP4, 박스 단위 분할, 반복 시 새 streamID·init·키, ENDED/SOURCE_ERROR | supervisor/sources.py, nvrproto/fmp4.py, camera_agent/pipeline.py | AT-03, AT-13 |
| FR-02 | YouTube URL 검사(호스트 정확 비교·ID만 추출), 전용 재생 탭(IFrame API), getDisplayMedia, Capture Handle 검증, MediaRecorder VP8 100ms, WSS → FFmpeg stdin, 종료 조건, 오류 코드 5종 | sources.py, PlayerPage.tsx, capture.ts, camera_agent | AT-04, AT-20 |
| FR-02A | 두 입력 동일 정규화(H.264 720p15 200ms fMP4), 동일 P2·P4 경로 | camera_agent/pipeline.py | AT-23 |
| FR-03 | MSE 재생, MIME 확인, 구독자별 재생 대기열 ≤3, 초과 시 최신 init·IDR 복귀, 3초 무신호 시 타일 가림, 평문 디스크·캐시 금지 | LivePlayer.ts, manager_agent/relay.py | AT-11, AT-17 |

## 3. 보안 프로토콜 요구사항

| ID | 요구사항 | 구현 위치 | 시험 |
|---|---|---|---|
| P1-1 | 로컬 CA, CA 개인키 Keychain, CA 지문 고정, 256비트 일회용 토큰(10분, 해시만 저장) | nvrproto/pki.py, keystore.py, security_server/service.py | AT-02 |
| P1-2 | 단말 X25519 임시 키, TLS 1.3 서버 인증으로 토큰·ID·역할·요청 ID·임시 공개키 제출, 원자적 소비 | nvrproto/enroll_client.py, security_server/enrollment.py | AT-02 |
| P1-3 | 중앙 Ed25519 키 생성, X.509 결합, 영상 서명 키 발급 금지, 서버 인증서 SAN | security_server/ca.py | 단위 시험 |
| P1-4 | PKCS#8 → HPKE Base(X25519/HKDF-SHA256/AES-256-GCM), info=도메인+요청ID, AAD=ID·역할·지문, 일치 확인·Keychain 저장·챌린지 서명 | nvrproto/hpke.py, enroll_client.py | RFC 9180 벡터, AT-02 |
| P1-5 | 봉인 후 원문 폐기, 전달 실패 시 인증서 폐기·재발급, 등록부에는 공개 정보만 | security_server/service.py | AT-02 |
| P1-6 | mTLS TLS 1.3, 0-RTT 없음, 체인·만료·폐기·역할·ID·대상 NVR 검사, 만료 24시간 전 갱신, 폐기 시 연결 종료 | nvrproto/tlsctx.py, nvr_server/authz.py | AT-02 |
| P2 | NVR이 연결별 K_up·u 생성(CSPRNG 32B), ACK 후 송출, nonceUp=0x00000001‖seq, AAD=enc(U), 연결·키·길이·순서·시간 검사 후 태그 검증, 5초마다 상태 보고, 15초 OFFLINE | camera_agent/nvr_link.py, nvr_server/ingest.py | AT-03, AT-11 |
| P3-1 | Δ=50ms, d=2, 검증 전 대기 한도 500ms/채널 8건/Manager 32MiB | nvrproto/tesla.py, verifier.py | AT-14, AT-17 |
| P3-2 | 세대별 η(256bit), L=72,000, F_e, A0, Kmac_i 용도 분리, 미래 값 비노출, 단조 시계 정수 ns, 절전·불일치 시 중단·새 세대 | nvrproto/tesla.py, clock.py | AT-15, AT-16 |
| P3-3 | 승인 트랜잭션+알림, (eventID,S,M,status,version,effectiveAt), 동일 ACK, 공백 시 전체 동기화, 1·2·4·8…30초 재시도, BOOT·KEY_ACK 검사, qFloor | security_server/outbox.py, nvr_server/view.py, verifier.py | AT-05, AT-10, AT-15 |
| P4-1 | 전역 q 원자 할당, nonceView=0x00000002‖q, AAD=enc(H), τ=HMAC(Kmac_i, enc(["NVR/media/v2",H,ct])), 주기 변경 시 재봉인 | nvr_server/publisher.py, nvrproto/envelope.py | AT-09 |
| P4-2 | D_i 이후 DISCLOSE, 영상 없어도 공개, 조기 공개 방지(모든 경로), 제어 우선 | publisher.py | AT-14, AT-16 |
| P4-3 | 수신→안전성 검사(t_rx+1ms<D_i)→대기→체인 검증(≤32)→HMAC(상수 시간)→GCM→재생 확정, 3회 연속 실패 재동기화 | nvrproto/verifier.py | AT-07, AT-08, AT-14 |
| P5 | 1시간/2²⁰회 교체, 승인 추가·회수 시 g 증가, 3초 미응답 재접속, 임대 15초, 체인 만료 5초 전 BOOT, 재기동·조기 공개 시 새 e·T0, Camera 재접속 시 새 키·streamID | publisher.py, ingest.py, security_link.py | AT-06, AT-10, AT-16 |
| ENC | 결정적 CBOR 배열, 고정 필드 순서, 16B UUID, 비정규·가변 필드·8MiB 초과 거부, WS 메시지당 봉투 1개 | nvrproto/cbor.py, envelope.py | 고정 벡터 |

## 4. 비기능 요구사항

| ID | 요구사항 | 확인 방법 |
|---|---|---|
| NF-01 | 127.0.0.1 바인딩, UI 8443 / 등록 9443 / Security mTLS 9444 / NVR mTLS 9543, 내부 UI는 0600 Unix 소켓 | `make doctor`, 통합 시험 |
| NF-02 | 시스템 전역 신뢰 자동 변경 금지, TLS 검증 비활성화 금지 | 코드 검토, README 절차 |
| NF-03 | 로그·DB·화면에 개인키·AES 키·체인 시드·체인 원문·토큰·평문 조각 비노출 | AT-02, AT-15 비밀 스캔 시험 |
| NF-04 | Manager 종단 간 지연 p95 ≤ 1초, 첫 화면 p95 ≤ 3초, 표시율 ≥ 99%, 송신→인증 p95 ≤ 150ms | AT-12, `make bench` |
| NF-05 | 영상별 전자서명 0회 | AT-18 계측 |
| NF-06 | 감사 30일 보존, 필수 지표 1초 갱신 | security_server/audit, UI |
| NF-07 | 실행 명령 make doctor/setup/dev/test/e2e/bench/down, 초기화는 별도 확인 | Makefile |

## 5. 구현상 해석과 결정 (PRD에 명시되지 않은 부분)

| 항목 | 결정 | 이유 |
|---|---|---|
| CA 키 종류 | ECDSA P-256 (주체 키는 PRD대로 Ed25519) | Chrome은 Ed25519 인증서 체인을 검증하지 않으므로 UI HTTPS(8443) 체인을 위해 CA는 ECDSA를 사용한다. 주체(Camera/NVR/Manager/Security) 인증서 키는 Ed25519. UI 서버 인증서도 ECDSA P-256 |
| HPKE 구현 | pyca/cryptography 51 내장 RFC 9180 구현 | AAD 인자를 받는 바인딩(`_encrypt_with_aad`)을 사용하며 RFC 9180 공식 벡터로 시험한다 |
| mTLS 서버 | aiohttp | Uvicorn ASGI scope가 TLS 피어 인증서를 제공하지 않아 mTLS 신원 결합에 aiohttp를 사용. UI/제어 API는 FastAPI+Uvicorn |
| 등록 토큰 전달 | 단말이 `등록 요청`(폴링 비밀 해시 포함) → 보안 승인자가 Security 화면에서 검토·승인 → 토큰 발급 → 요청한 단말만 폴링 비밀로 1회 수령 | UI-04 "등록 검토"와 P1 토큰 절차를 함께 충족하고 토큰을 화면·로그에 노출하지 않는다 |
| 세션 | 화면 슬롯별 독립 쿠키(`__Host-nvr-{security,nvr,camera,lab,viewer}`) | 하나의 브라우저에서 4개 화면을 독립적으로 열 수 있고, 시청자 2명은 PRD대로 별도 브라우저 프로필 사용 |
| UI 게이트웨이 위치 | Supervisor 프로세스 내부 | PRD 실행 단위(Security, NVR, Supervisor, Camera, Manager) 유지. Supervisor는 승인·키 발급 권한 없음 |
| Camera/Manager 제거 | 에이전트가 자신의 mTLS 인증서로 Security에 자진 폐기(decommission) 요청 | Supervisor에 폐기·회수 권한을 주지 않기 위함 |
| MP4 반복 | 반복마다 FFmpeg 재시작 + 새 streamID·키·init | FR-01.4 |
| MSE | `sequence` 모드, streamID 변경 시 MediaSource 재생성 | 스트림마다 PTS가 0부터 시작 |
| 절전 감지 | `time.monotonic_ns`(절전 시 정지)와 `CLOCK_MONOTONIC`(절전 포함) 차이 > 1초 | macOS 시계 특성 |
