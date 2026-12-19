# TASKS

상태: `[ ]` Pending · `[~]` In Progress · `[x]` Completed · `[!]` Blocked
PRD §8 구현 순서(단계 1~5)를 따른다. 각 작업은 `ID | 의존 | 산출물 | 검증`으로 기록한다.

## 단계 0 · 분석과 설계

- [x] T00-01 | - | PRD 분석, 요구사항 추적표 `docs/REQUIREMENTS.md` | 검토
- [x] T00-02 | T00-01 | `ARCHITECTURE.md` | 검토
- [x] T00-03 | T00-01 | `API_CONTRACTS.md`(v1.1에서 이름 변경), `contracts/ws-messages.md` | 검토
- [x] T00-04 | T00-01 | `docs/DATABASE_SCHEMA.md` | 마이그레이션과 일치
- [x] T00-05 | T00-01 | `SECURITY.md` | 검토
- [x] T00-06 | T00-01 | `TASKS.md` | -
- [x] T00-07 | T00-02 | 저장소 디렉터리 구조, git 초기화 | `ls`
- [x] T00-08 | - | 환경 확인·구성: uv 0.14, Python 3.12.16, Node 20, pnpm 9, FFmpeg 7.1, Chrome 159, Keychain | 사전 검증: HPKE RFC 9180 벡터, Ed25519 mTLS TLS1.3, fMP4 GOP3 분할

## 단계 1 · 저장소, 화면 경로, Supervisor, 계정·역할, 마이그레이션

- [x] T01-01 | T00-07 | `nvrproto` 기반: config/paths, SQLite 헬퍼·마이그레이션, 오류 모델, 로그 마스킹, SecretBytes | 단위 시험 `test_foundation.py`
- [x] T01-02 | T01-01 | Supervisor DB 마이그레이션 | 단위 시험
- [x] T01-03 | T01-02 | 계정(scrypt)·역할·슬롯 세션·CSRF·멱등성 | RBAC 시험 `test_supervisor_auth.py`, `integration/test_gateway.py`
- [x] T01-04 | T01-02 | 프로세스 관리자(생성·종료·고아 방지·재기동 복원) | 실제 자식 프로세스 통합 시험 `integration/test_procman.py`
- [x] T01-05 | T01-03, T01-04 | 실험 토폴로지 API(dryRun·적용·작업·재시도) | 3/2→5/3→3/2 고아 0 (스텁 에이전트 프로세스) — 실제 에이전트 AT-01은 T05-07
- [x] T01-06 | T01-03 | UI 게이트웨이(HTTPS 8443, 보안 헤더, unix 소켓 HTTP/SSE/WS 중계) | 인프로세스 통합 시험, 실제 HTTPS 리스너 E2E(SPKI 고정 브라우저)
- [x] T01-07 | T01-06 | React 앱 4개 화면 경로 + 로그인 | `make ui` 빌드, E2E `test_dashboards.py`
- [x] T01-08 | T01-04 | `scripts/nvrctl.py` + Makefile(doctor, setup, dev, down, status, reset) | 실행 확인(`make doctor`, `make dev`, `make status`, `make down`)

## 단계 2 · P1, 인증서·등록·승인, 알림과 임대, CBOR, 키 교체 단위 시험

- [x] T02-01 | T01-01 | 결정적 CBOR 코덱(비정규·8MiB·형식 거부) | 단위 시험 `test_cbor_crypto.py`
- [x] T02-02 | T02-01 | AES-256-GCM 키 객체(nonce 규칙, 2²⁰·1시간 한도), HPKE 래퍼 | RFC 9180 벡터 `test_cbor_crypto.py`
- [x] T02-03 | T02-02 | PKI: CA(ECDSA, Keychain), 주체 인증서(Ed25519), 신원 파싱, TLS 1.3 컨텍스트, CA 고정 | 실제 루프백 mTLS 시험 `test_pki_tls.py`
- [x] T02-04 | T02-03 | Keychain 키 저장소 | 실제 Keychain 통합 시험 `integration/test_keychain.py`
- [x] T02-05 | T02-03 | Security 등록 서버(9443): 등록 요청·검토·토큰·HPKE 봉인·소유 증명 | AT-02 제어부 `integration/test_security_p1.py`, 실제 프로세스·Keychain `test_security_process.py`
- [x] T02-06 | T02-05 | 공통 등록 클라이언트(에이전트·NVR) `nvrproto/enrollment.py`, 신원 고정 TLS 클라이언트 `nvrproto/tlsclient.py` | 응답 유실 복구·갱신 시험
- [x] T02-07 | T02-05 | Security mTLS(9444): 접근 요청, 권한, outbox 재시도, 임대, 상태 보고, 자진 폐기, 갱신 | AT-10 제어부(실제 mTLS 수신기로 순서·재시도·회수 완료 확인). NVR 측 적용은 T04-05
- [x] T02-08 | T02-07 | Security UI API + Security 화면 | UI API(역할 검사) 시험, 등록 승인·권한 회수 E2E
- [x] T02-09 | T02-01 | 고정 시험 벡터 생성·검증(정상·오류) `scripts/gen_vectors.py` | 독립 참조 구현 대조 `test_vectors.py`

## 단계 3 · MP4 → Camera → NVR 실제 암호화 전송과 MSE 재생

- [x] T03-01 | T02-01 | fMP4 분할기(init/media, tfdt·trun, avcC 코덱 문자열) + P2 수집 검증 코어 | 실제 FFmpeg 출력 시험 `test_fmp4.py`, `test_ingest.py`
- [x] T03-02 | T01-05 | MP4 업로드·ffprobe 검사·입력 설정(revision) | AT-13 (E2E·통합)
- [x] T03-03 | T02-06, T03-01 | Camera 에이전트: NVR 수집 링크, P2 봉인, FFmpeg 파이프라인, 반복 | 실제 Security·NVR·FFmpeg 통합 시험 `test_nvr_p2.py`(AT-03의 NVR 수신 부분. 화면 포함 AT-03은 T05-07)
- [x] T03-04 | T02-07, T03-03 | NVR 수집: P2 검증·UPACK·상태 보고·OFFLINE | 변조(암호문·헤더·S/C·위조 키·태그 절단)·재전송·미배정·폐기 차단 `test_nvr_p2.py`
- [x] T03-05 | T03-04 | NVR 화면 라이브(MSE) | 검증 프레임 WebSocket 시험, 9분할 E2E·10분 부하
- [x] T03-06 | T03-02 | Camera 화면(MP4) | E2E

## 단계 4 · P3~P5, 두 Manager 동시 재생, 가입·회수

- [x] T04-01 | T02-01 | TESLA 체인·스케줄·MAC (가상 시계 시험 우선) | AT-14 (가상 시계) `test_tesla.py`
- [x] T04-02 | T04-01 | P4 봉투, 공개 일정, 재봉인 (순수 로직 `PublisherCore`; 소켓·타이머는 T04-04) | AT-09, AT-16 (가상 시계) `test_verifier.py`
- [x] T04-03 | T04-01 | Manager 검증기(4.3) | AT-07, AT-08, AT-15, AT-17 (가상 시계) `test_verifier.py`
- [x] T04-04 | T04-02, T03-04 | NVR 시청 서버: HELLO/BOOT/KEY_ACK, 구독자 큐, CHANNELS, INIT_REQ | AT-05, AT-15 `test_view_p4.py` (실제 프로세스 간)
- [x] T04-05 | T04-04, T02-07 | 권한 이벤트 → 키 교체(g), 회수 완료 보고, 임대 만료 | AT-06, AT-10 `test_view_p4.py` (Security 16초 실제 중단·재기동)
- [x] T04-06 | T04-03, T04-04 | Manager 에이전트 + 중계 + Manager 화면(시청) | AT-05, AT-12(첫 화면 30회·10분 부하) E2E
- [x] T04-07 | T04-02 | 체인 정상 교체, 절전 감시, 조기 공개 대응 | AT-16 `test_view_p4.py` (정상 교체는 L=300 실측. 절전·조기 공개는 감시기/공개값 주입 시뮬레이션)

## 단계 5 · 입력 선택·전환, YouTube 탭 캡처, 장애 복구, 진단·부하

- [x] T05-01 | T03-06 | 입력 선택·전환(FR-00), 확인 대화상자, 이전 streamID 무효화 | AT-19, AT-21 E2E
- [x] T05-02 | T05-01 | YouTube URL 검사, capture-sessions(1회용), 재생 탭(IFrame + Capture Handle) | AT-20(선택 창 불필요 사례), AT-22 E2E
- [x] T05-03 | T05-02 | 탭 캡처 WebM WSS → FFmpeg stdin | 통합 `test_capture_p5.py`, AT-04 자동 선택 보조 실행(실제 YouTube 탭)
- [x] T05-04 | T04-05 | 장애 복구: Camera 재접속, NVR 재기동, 느린 구독자 | AT-11 E2E
- [x] T05-05 | T04-06 | 지표(CPU·RSS·암호 호출 수), `make bench`(암복호·인증·전송 성능), `make soak` | AT-12, AT-18 (60초 예열 + 10분)
- [x] T05-06 | T05-03 | Playwright E2E (`make e2e`, `make soak`, `make e2e-capture`) | 17건 통과, 부하 1건 통과, 캡처 1건(자동 선택) 통과
- [x] T05-07 | T05-06 | AT-01~23 수행, `TEST_REPORT.md` | 보고서(미실행 항목 명시)
- [x] T05-08 | T05-07 | `README.md`(설치·실행·시험·인증서 신뢰·종료) | 검토
- [!] T05-09 | T05-06 | 사람이 공유 선택 창을 조작하는 YouTube 시험: AT-04, AT-20(거부·잘못된 탭·공유 종료), AT-23 | 사용자 조작 필요: `make e2e-capture`, `make e2e-at23` (TEST_REPORT.md §6)

## 단계 6 · v1.1 동적 구성, 대시보드 분리, 데모 자동화

분석 결과(§0): 기존 구조(Supervisor 게이트웨이 8443 + unix 소켓 백엔드, 토폴로지 서비스, P1~P5)는 유지한다.
일시 정지 버그 원인은 Camera 화면 `<video controls loop autoPlay>`가 미리보기일 뿐 에이전트와 연결되지 않아,
화면 재생 상태와 무관하게 FFmpeg(`-re`)가 파일을 끝까지 송신하는 것이다. 하드코딩 항목: 개수 한도 1~8·기본 3/2,
슬롯 쿠키(`__Host-nvr-<slot>`)가 포트와 무관해 같은 브라우저에서 Camera 두 개를 로그인하면 서로 덮어씀, 계정은
`camop`·`viewer-xxxx` 고정 이름. P2는 이미 "새 스트림마다 새 streamID·K_up·seq 0"이므로 일시 정지/재개를
"스트림 종료 → 새 스트림"으로 구현하면 암호 프로토콜을 바꾸지 않고 nonce 재사용이 생기지 않는다.

- [x] T06-01 | - | 설정 계층: `.env`/`.env.example`, `supervisor/settings.py`(DEMO_*, 기본 포트, 개수 한도 1~16, 기본 2/2, 기본 영상, 레이아웃) | 단위 시험
- [x] T06-02 | T06-01 | 인스턴스 레지스트리·포트 리스너(3000/3100/3200+N/3300+N HTTPS, 동적 생성·종료), 포트별 Origin, `/v1/instance` | 통합(게이트웨이 ASGI), E2E 시험 1~3·11(실제 TLS 리스너: 포트 열림·닫힘, `/v1/instance`)
- [x] T06-03 | T06-02 | 세션 격리: 인스턴스별 쿠키 이름·세션 바인딩, 계정 범위(camera_NN → 해당 Camera만), 제거 시 세션 회수 | 단위·통합, E2E 시험 4(한 브라우저 컨텍스트 6개 대시보드), 시험 3(제거 계정 거부)
- [x] T06-04 | T06-03 | 데모 계정 자동 생성(security_admin, nvr_admin, camera_NN, manager_NN, 비밀번호는 0600 파일·scrypt), 운영 모드에서 비활성 | 단위, E2E 시험 11
- [x] T06-05 | T06-04 | 1회용 로그인 티켓(URL fragment, 60초, 인스턴스 바인딩), 데모 자동 입력·자동 로그인 UI | 단위·통합, E2E 시험 4(재사용 거부, 로그에 티켓 없음). 자동 입력은 API 조건만 통합 시험, 화면 폼 채움은 기본 켜짐 변경 뒤 브라우저로 확인
- [x] T06-06 | - | Camera 스트림 상태 기계(재생·송신·화면 연결 분리, stateVersion), MP4 일시 정지=FFmpeg 중단+스트림 종료, 재개=새 스트림(-ss), seek·ended, 송신 seq 선점(nonce 안전) | 단위·통합(실제 NVR·FFmpeg), E2E 시험 5·6
- [x] T06-07 | T06-06 | YouTube 일시 정지/재개(플레이어 상태 → BroadcastChannel → 캡처 소켓 제어 메시지 → 새 WebM·새 스트림) | 통합 `test_youtube_pause_resume_opens_new_stream`(에이전트·NVR 쪽). 브라우저 쪽은 T06-18
- [x] T06-08 | T06-06 | 에이전트 이벤트 WS → 게이트웨이 이벤트 허브, SSE 즉시 전달(CAMERA_STREAM_*), 시스템 감시기, 이벤트 로그(민감 정보 없음) | 통합, E2E 시험 5·6(SSE 전파 6 ms / 263 ms)
- [x] T06-09 | T06-06 | Camera 화면: 원본 플레이어 ↔ 에이전트 동기화, 송신 상태 표시, 화면 연결(presence) WS, 데모 모드 창 닫힘 → 송신 중지 | E2E 시험 5·6(`video.pause()`/`play()`), 시험 9(창 닫힘 3.62 s)
- [x] T06-10 | T06-08 | Manager 화면: PAUSED/STOPPED/ENDED/DISCONNECTED 표시·마지막 프레임 유지, Manager 측 로컬 일시 정지 | E2E 시험 5(PAUSED 전파), 시험 7(로컬 일시 정지)
- [x] T06-11 | T06-08 | NVR 화면 관제: System Configuration, Demo Control, 개요 카드, Camera·Manager 관리 표(동작 버튼), 이벤트 로그 | E2E 시험 1~10(관제 API·SSE), 통합(개수 변경·동작 검증)
- [x] T06-12 | T06-02 | 창 실행기(Chrome CDP 파이프, 루프백·권한·허용 목록, 중복 방지·재열기), Launch All, Arrange(Auto/2×2/3×2/3×3) | 통합, E2E 시험 1·2·8·9(화면 없는 실행기), 배치 계산 단위 시험, 실행기 배치 실측(요청 = 실제 창 경계, 4개 배치). 화면 있는 실행기의 실제 배치는 T06-18
- [x] T06-13 | T06-04, T06-12 | Start/Stop/Reset Demo 오케스트레이터(등록·승인 감사 기록, 기본 영상, 송신, Manager 접속) | E2E 시험 1~3, 10
- [x] T06-14 | T06-13 | 단일 시작 명령 `make demo`(핵심 서비스 + NVR 화면), nvrctl 포트 점검 | 실행 확인(시험 11의 운영 모드 ↔ 데모 모드 재기동, 매 시험 실행 전후)
- [x] T06-15 | T06-01~14 | 시험 1~11 Playwright E2E(`tests/e2e/test_v11_demo.py`, `make e2e-v11`), 기존 단위·통합·E2E 회귀 | 시험 1~11 통과(380 s, 창 배치 수정 뒤 1·8·9 재통과), 기존 E2E 17건 통과(0 건너뜀), 단위·통합 214건 통과(기존 180 + v1.1 34)
- [x] T06-16 | T06-15 | 시험 12 성능(1/1, 2/2, 4/4, 8/4 실측, `make perf-v11`) | `test-results/perf-v11/`
- [x] T06-17 | T06-16 | 문서: README, DEMO_GUIDE, ARCHITECTURE §8, API_CONTRACTS, SECURITY §11, TEST_REPORT §8, .env.example, `contracts/openapi.json` | 검토(문서의 동작 설명을 코드와 대조)
- [!] T06-18 | T06-15 | 사람이 화면을 보거나 조작해야 하는 확인: 화면 있는 실행기의 창 배치(실제 위치·여러 모니터), 팝업 대체 경로, YouTube 재생 탭 일시 정지 → 캡처 일시 정지(공유 선택 창) | 사용자 조작 필요 (TEST_REPORT.md §8.5)

진행 메모(v1.1): 결정: DEMO_AUTOFILL 기본값 true(데모 모드에서 주소를 직접 열어도 폼 채움·로그인, `false`로 끌 수 있음), 티켓 발급 전 데모 계정 비밀번호를 scrypt로 실제 검증, 8443 통합 콘솔은 호환 목적으로 유지, 일시 정지·재개는 기존 STREAM_CLOSE/STREAM_OPEN으로 구현(프로토콜 변경 없음, 사유 값만 추가).

## 변경 기록

| 시각 | 작업 | 내용 |
|---|---|---|
| 2026-12-18 | T00-01~08 | 설계 문서 작성, 환경 구성(uv·Python 3.12 설치), 사전 검증 3건 통과 |
| 2026-12-18 | T01-01, T02-01~04, T02-09, T03-01, T04-01~03 | 프로토콜 코어 구현, 단위·통합 97건 통과. 가상 시계 AT 시험은 프로토콜 로직 검증이며, 실제 프로세스 간 AT 수행은 T05-07에서 별도 기록 |
| 2026-12-18 | - | 같은 폴더에 다른 세션이 쓴 호환되지 않는 파일(`tests/tesla_harness.py`, `test_cbor_crypto.py`, `pyproject.toml` 수정) 발견. 사용자 확인 후 삭제·재작성 |
| 2026-12-18 | T01-02~05 | Supervisor(인증·CSRF·멱등·토폴로지·프로세스 관리) 구현, 누적 122건 통과 |
| 2026-12-18 | T02-05~07, T02-08(API) | Security Server(등록 TLS·mTLS·UI 소켓·outbox·유지보수), 공통 등록 클라이언트(임시 키 승격·복구), 신원 고정 커넥터, P1 시험 벡터 추가. 누적 140건 통과 |
| 2026-12-19 | T03-03, T03-04, T03-05(API) | NVR Server(권한 스냅샷·임대·이벤트 적용·P2 수집·라이브 소켓), Camera 에이전트(FFmpeg 1배속·P2 봉인·반복마다 새 streamID/K_up·재접속·자체 폐기). 수정: FFmpeg 종료 시 stdout 미배출로 `wait()` 정지, EOF 일괄 출력 → 프레임 캡처 시각까지 송신 보류, 전송률 계산식. 누적 155건 통과 |
| 2026-12-19 | T04-04, T04-05, T04-06(에이전트), T04-07 | NVR `ViewHub`(P3 BOOT·P4 봉인·50ms 공개 타이머·P5 재키잉·임대 정지·체인 교체·절전/조기 공개 재설정), Manager 에이전트(`ViewLink` 검증·중계·접근 요청·자동 접속). 실제 프로세스 간 AT-05~10, AT-15~17 시험 18건. 시험 측 수정: 회수 API 202 응답, AT-09 nonce 중복 판정을 "서로 다른 봉인 간"으로 정정. 누적 173건 통과 |
| 2026-12-19 | T01-06~08, T02-08, T03-02, T03-05, T03-06, T04-06 | React 4개 화면(Security·NVR·Camera·Manager)과 로그인, HTTPS 게이트웨이, `nvrctl`·Makefile. 수정: 자식 프로세스 로그 중복(`<name>.console.log` 분리), NVR 동기화가 Security outbox 푸시보다 먼저 회수를 반영하면 회수 완료가 보고되지 않던 경쟁(결정적 회귀 시험 추가), 입력 적용 직후 이전 revision으로 시작하던 경쟁(SSE가 새 revision을 보일 때까지 시작 비활성), `events.ts`가 문자열 오류 스냅샷에서 TypeError로 멈추던 문제 |
| 2026-12-19 | T05-01~04 | 입력 선택·전환, YouTube URL 검사·재생 탭·탭 캡처(WebM → FFmpeg stdin), 장애 복구. 수정: `-fflags +nobuffer`가 파이프 VP8 디코딩을 깨뜨려 제거(탐색 크기 제한은 유지) |
| 2026-12-19 | T05-05 | `cryptostats`(프로세스별 암호 호출 수, 입력값 미기록), NVR·Manager 큐 손실 지표, `make bench`, `make soak`. 수정: 20초 반복마다 바뀌는 streamID에서 MSE 재생이 끊기지 않도록 연속 처리와 버퍼 틈 건너뛰기, 1초 미만 지연 누적(p95 998 ms)을 재생 속도 1.15배 따라잡기로 해소(p95 ≤ 805 ms) |
| 2026-12-19 | T05-02, T05-06 | 보안 수정: 공유가 끝난 captureId로 다시 시작할 수 있던 문제 → captureId 1회용(시작 시 점유, 실패 시 반환, 소켓 종료 시 폐기), 통합 시험 추가. 백엔드가 JSON이 아닌 응답을 주면 502 BACKEND_PROTOCOL. `make openapi`(contracts/openapi.json). AT-12 첫 화면 30회, AT-20 자동 사례 추가. 누적 단위·통합 180건, E2E 17건 통과 |
| 2026-12-19 | T05-03, T05-06 | 캡처 시험: Chrome은 시크릿(Playwright 기본 컨텍스트) 프로필에서 다른 탭의 Capture Handle을 노출하지 않음을 확인 → 시험 브라우저를 일반 프로필(persistent context)로 변경, 화면의 WRONG_TAB 안내에 시크릿 창 원인 추가. YouTube 임베드 재생 버튼 마크업 변경 대응(플레이어 중앙 클릭). AT-04·AT-20(잘못된 탭·공유 종료) 자동 선택 보조 실행 통과, 수동 실행은 미실행 |
| 2026-12-19 | T05-06 | AT-23 자동 선택 시도 실패: YouTube가 자동화 브라우저에서 영상 43.6초 지점에 재생을 멈춤(오류 5, 캡처 없이 영상 2개로 재현) → 캡처 입력 정지 10초 후 에이전트가 공유를 종료(설계대로). 우회하지 않고 시험을 분리: `make e2e-capture`는 AT-04 공유 직전에 재생을 시작(재생 9.6초 안에 확인 종료), AT-23은 `make e2e-at23`으로 운영자가 자동화되지 않은 Chrome(임시 프로필, UI 공개키 고정)에서 공유. 측정 중 공유가 끊기면 실패로 기록. 시험 함수의 변수 가림 버그 수정 |
| 2026-12-19 | T01-06, T01-08 | 최종 실행 점검(`make doctor` → `make down` → `make dev`). 수정: `make down`이 pid 파일 삭제 직후 아직 종료 중인 Supervisor 자신을 남은 프로세스로 세던 문제(프로세스 종료를 직접 대기), 브라우저가 먼저 끊긴 라이브 소켓을 닫을 때 WebSocketDisconnect 추적 로그가 남던 문제(이전 350건 → 0건). 재기동 후 단위·통합 180건, E2E 17건 통과 |
| 2026-12-19 | T05-07, T05-09 | `TEST_REPORT.md` 작성(통과 19, 부분 2, 미실행 2). 멈춘 화면은 새 프레임이 없어 10초 뒤 공유가 끝나므로 YouTube 시험 기본 영상을 Big Buck Bunny(10분 35초)에서 Sintel(14분 48초, CC BY 3.0)로 변경하고 AT-23 안내·README에 일시 정지 주의 추가. 자동 선택 캡처 시험 재실행 통과(AT-04 보조, AT-20 잘못된 탭·공유 종료) |
| 2026-12-19 | T06-01~05, T06-08, T06-12~13 | v1.1 서버 측: 설정 계층, 인스턴스 레지스트리·포트별 HTTPS 리스너, 대시보드별 쿠키·세션 바인딩, 데모 계정·1회용 티켓·자동 입력, 이벤트 허브·SSE, 창 실행기(CDP 파이프), 데모 오케스트레이터. 단위 25건·통합 7건 추가 |
| 2026-12-19 | T06-06, T06-09~11 | Camera 스트림 상태 기계와 원본 플레이어 연동(일시 정지 = 스트림 종료, 재개 = 새 스트림·새 키), presence, Manager 상태 표시·로컬 일시 정지, NVR 관제 화면 |
| 2026-12-19 | T06-15 | 시험 중 수정: (1) 같은 Camera 화면이 여럿일 때 따라가는 화면의 `play()`가 SEEK로 보고되어 스트림이 재시작(재개 후 2.8 s 공백) → 자기 명령 이벤트 구분(`ownCommand`)·에이전트 위치 추종, 시험 5·6에 재시작 0 검사 추가. (2) 관제 Manager 실패 수에 의도적 폐기가 합산 → 실패와 폐기 분리. (3) 시험 3 검사: 반복마다 seq가 0부터라 NVR 수신률(5 조각/s)로 판정 |
| 2026-12-19 | T06-16 | 성능 측정기 수정: 자원 표본을 한 번만 찍어 짧게 사는 FFmpeg를 놓침 → 2초마다 프로세스 트리 재탐색, CPU 시간 차분 합산. 재실행 결과만 보고 |
| 2026-12-19 | T06-07 | YouTube 일시 정지·재개 통합 시험 추가(캡처 소켓 pause/resume, 정지 중 WebM 버림, 새 streamID·keyId) |
| 2026-12-19 | T06-15 | 기존 E2E 회귀: Camera 이름이 `Camera 01`(두 자리)로 바뀌어 `Camera 1 등록` 검사가 실패, 기본 구성이 2/2로 바뀌어 Camera 3대가 필요한 인수 시험 9건이 건너뛰어짐 → 검사 문자열 수정, `topology` 고정 장치가 실험 구성 API로 3/2까지 늘리고 `test_dashboards.py`를 먼저 실행. 17건 통과(0 건너뜀) |
| 2026-12-19 | T06-12 | 창 배치 실측: 화면 없는 실행기에서 `/v1/system/arrange` 4개 배치 모두 200이었지만 6개 창 모두 요청과 실제 경계가 달랐다. Chrome이 창 폭을 500 px 미만으로 줄이지 않아(266 → 500) 창이 겹치고 화면 밖으로 나감(1440 px 화면의 3열 480 px도 해당) → 최소 폭 500 px를 지키고 열 간격을 줄여 마지막 열이 화면 끝에 맞도록 수정, 단위 시험 추가. 재실측: 4개 배치 × 6개 창 모두 요청 = 실제 (`test-results/e2e-v11/arrange.json`) |
| 2026-12-19 | T06-05 | `DEMO_AUTOFILL` 기본값을 데모 모드에서 true로 변경. 주소를 직접 열어도 폼을 채우고 로그인한다. `false`로 끌 수 있고, `DEMO_MODE=false`에서는 계속 꺼진다 |
| 2026-12-19 | T06-17 | 문서: API_CONTRACT.md → API_CONTRACTS.md(§6 시스템·데모 API), ARCHITECTURE §8, SECURITY §11, DEMO_GUIDE.md, README §5, TEST_REPORT §8, `make openapi`(43 경로) |
