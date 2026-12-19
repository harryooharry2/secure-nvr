# Secure NVR 시스템 아키텍처

PRD v2.1 기준 macOS 로컬 구현. 요구사항 추적은 `docs/REQUIREMENTS.md`, 프로토콜은 `SECURITY.md`, API는 `API_CONTRACTS.md`, DB는 `docs/DATABASE_SCHEMA.md`.

## 1. 실행 단위와 신뢰 경계

```mermaid
flowchart LR
  subgraph Browser["브라우저 (Chrome, HTTPS 8443)"]
    UI1["/camera"]; UI2["/nvr"]; UI3["/manager"]; UI4["/security"]; PT["/player/:id (YouTube 탭)"]
  end
  subgraph SUP["Supervisor 프로세스"]
    GW["UI 게이트웨이 FastAPI :8443<br/>세션·CSRF·역할·Origin 검사"]
    PM["프로세스 관리자<br/>topology·jobs·camera_sources"]
  end
  subgraph SEC["Security Server 프로세스"]
    EN["등록 :9443 (TLS 1.3 서버 인증)"]
    SI["내부 mTLS :9444"]
    SU["UI API (unix socket)"]
    CA["CA (키: Keychain)"]
    SDB[("security.db")]
  end
  subgraph NVR["NVR Server 프로세스"]
    NI["mTLS :9543<br/>/v1/ingest /v1/view /v1/internal/grant-events"]
    PUB["P4 발행기·TESLA 체인·공개 타이머"]
    NU["UI API (unix socket)"]
  end
  CAM["Camera 에이전트 × N<br/>FFmpeg → fMP4 → P2"]
  MGR["Manager 에이전트 × M<br/>TESLA 검증 → GCM → 중계"]

  UI1 & UI2 & UI3 & UI4 & PT -->|HTTPS/WSS/SSE| GW
  GW -->|0600 unix socket| SU & NU
  GW -->|0600 unix socket| CAM & MGR
  PM -->|spawn/terminate| CAM & MGR
  CAM -->|P1 등록| EN
  MGR -->|P1 등록| EN
  NVR -->|P1 등록| EN
  CAM ==>|"mTLS WSS P2 [U, ctUp]"| NI
  NI ==>|"mTLS WSS P4 BOOT/DATA/DISCLOSE"| MGR
  NVR -->|mTLS 상태 보고·권한 동기화| SI
  SEC -->|mTLS 권한 알림| NI
  MGR -->|mTLS 접근 요청| SI
```

| 프로세스 | 모듈 | 리스너 | 책임 | 비밀 보유 |
|---|---|---|---|---|
| Security Server | `apps/security/security_server` | 127.0.0.1:9443(TLS), 127.0.0.1:9444(mTLS), `security-ui.sock` | 등록부, CA, 토큰, HPKE 봉인, 접근 승인, 알림(outbox), 임대, 감사 | CA 키(Keychain), Security 키(Keychain) |
| NVR Server | `apps/nvr/nvr_server` | 127.0.0.1:9543(mTLS), `nvr-ui.sock` | K_up 발급, P2 검증, NVR 화면 송출, P4 재암호화, TESLA 체인·공개, 구독 세션, 키 교체 | NVR 키(Keychain), K_up/K_view/η/체인(메모리) |
| Supervisor | `apps/supervisor/supervisor` | 127.0.0.1:8443(HTTPS) | 계정·세션, UI 게이트웨이, React 정적 파일, 실험 토폴로지, 자식 프로세스 수명주기, 카메라 입력 설정·MP4 저장 | UI TLS 키(Keychain), 비밀번호 해시 |
| Camera 에이전트 | `apps/camera/camera_agent` | `cam-<hex>.sock` | 등록, NVR 수집 연결, FFmpeg(MP4/WebM) → fMP4 분할 → AES-256-GCM | 카메라 키(Keychain), K_up(메모리) |
| Manager 에이전트 | `apps/manager/manager_agent` | `mgr-<hex>.sock` | 등록, 접근 요청, BOOT 검증, TESLA·HMAC·GCM 검증, 검증된 fMP4만 브라우저로 중계 | Manager 키(Keychain), K_view/체인 공개값(메모리) |

- **영상은 Security Server를 통과하지 않는다.** NVR은 복호화 신뢰 지점이다.
- 모든 TCP 리스너는 127.0.0.1에만 바인딩한다. 내부 UI 연결은 0600 Unix 소켓을 사용한다. macOS의 소켓 경로 길이 제한(104바이트) 때문에 소켓은 `/tmp/securenvr-<uid>-<sha256(root)[:8]>/`(0700, 소유자 확인) 아래에 둔다.
- 게이트웨이는 세션 사용자 신원을 `X-NVR-User`, `X-NVR-Roles`, `X-NVR-Manager-Id` 헤더로 백엔드에 전달하고, 백엔드도 역할을 다시 검사한다.
- 같은 OS 계정에서 동작하는 프로세스 분리는 개발용이다(PRD 2절 위협 모델).

## 2. 데이터 흐름

### 2.1 MP4 입력 → NVR → Manager

```mermaid
sequenceDiagram
  participant B as Camera 화면
  participant G as 게이트웨이
  participant C as Camera 에이전트
  participant N as NVR
  participant M as Manager 에이전트
  participant V as Manager 화면
  B->>G: POST /v1/cameras/{id}/assets (multipart)
  G->>G: 무작위 파일명, var/assets 저장, ffprobe·첫 프레임 검사
  B->>G: PUT /v1/cameras/{id}/source {type:MP4, assetId, loop, revision}
  B->>G: POST /v1/cameras/{id}/start {sourceRevision}
  G->>C: POST /start (unix socket, 자산 경로 전달)
  C->>N: STREAM_OPEN (mTLS)
  N->>C: UPKEY(streamID, u, K_up)
  C->>N: UPKEY_ACK
  C->>C: FFmpeg -re → fMP4 → init/media 박스 분할
  C->>N: [U, AES-GCM(K_up, 0x00000001‖seq, frag, enc(U))]
  N->>N: 연결·키·순서·시간·태그 검증
  N->>C: UPACK(seq)
  N->>G: NVR 화면용 검증된 fMP4 (unix socket WS)
  N->>M: DATA[H, ct(K_view, 0x00000002‖q), τ=HMAC(Kmac_i)]
  N->>M: DISCLOSE(e, i, a_i) at D_i
  M->>M: 안전성 검사 → 체인 → HMAC → GCM → 순번 확정
  M->>V: 검증된 fMP4 (게이트웨이 경유 WSS)
```

### 2.2 YouTube 입력

`/player/:cameraId?h=<handle>` 전용 탭(IFrame Player, Capture Handle 설정) → Camera 화면에서 `getDisplayMedia` → 핸들·출처 검증 → 운영자 확인 → `POST /start {captureId}` → `WSS /v1/ui/cameras/{id}/capture` 첫 메시지로 captureId 검증 → MediaRecorder(`video/webm;codecs=vp8`, 100ms) → 에이전트 FFmpeg stdin → 이후는 2.1과 동일(P2·P4).

### 2.3 승인·합류·회수

1. Manager 화면 `접근 요청` → 게이트웨이 → 본인 Manager 에이전트 → Security `POST /v1/access-requests`(Manager mTLS).
2. Security 화면 `승인` → 단일 트랜잭션으로 grants 갱신 + NVR 권한 버전 증가 + outbox 이벤트.
3. outbox 발송기 → NVR `POST /v1/internal/grant-events`(Security mTLS). NVR은 버전 순서대로 적용, 공백 시 `GET /v1/internal/grants` 전체 동기화.
4. NVR은 승인 추가·회수 시 시청 키 세대 g를 증가시키고 기존 큐를 비운 뒤, 남은 구성원에게 `REKEY` → `HELLO(r)` → `BOOT` → `KEY_ACK` 순서로 새 키를 개별 전달하고 새 init부터 재개한다.
5. 회수 시 NVR은 대상 연결을 종료하고 새 세대 전환 후 `POST /v1/internal/grant-events/{eventId}/applied`로 완료를 보고한다. Security 화면은 그 전까지 `회수 처리 중`을 표시한다.

## 3. 상태 기계

### Camera 송신 상태 (FR-00)

```mermaid
stateDiagram-v2
  [*] --> UNCONFIGURED
  UNCONFIGURED --> PREPARING: 입력 설정(업로드/URL)
  PREPARING --> READY: 검사 통과
  PREPARING --> SOURCE_ERROR: 검사 실패
  READY --> STARTING: 전송 시작(READY ∧ 등록 ACTIVE)
  STARTING --> STREAMING: UPKEY_ACK 후 init·첫 media UPACK 수신
  STARTING --> SOURCE_ERROR: FFmpeg 오류
  STREAMING --> READY: 전송 중지
  STREAMING --> ENDED: 반복 해제 상태에서 파일 끝
  STREAMING --> SOURCE_ERROR: 입력 손상
  STREAMING --> STARTING: NVR 재접속(새 키·streamID)
  ENDED --> STARTING: 전송 시작
  SOURCE_ERROR --> PREPARING: 입력 재설정
```

YouTube 입력은 브라우저 측에서 `공유 승인 → 핸들 검증 → 미리보기 확인`까지 통과해야 `전송 시작`이 활성화된다. 공유 종료 시 에이전트는 송신을 중단하고 `SHARE_ENDED`를 표시한다.

### Manager 채널 검증 상태 (P4 4.3)

`수신 → 안전성 검사 → 키 공개 대기 → 체인 검증 → HMAC 검증 → GCM 복호화 → 재생 확정`. 각 단계 실패는 해당 타일에만 반영하고, 연속 3회 실패 시 BOOT 재동기화.

## 4. 저장소 구조

```text
apps/
  security/security_server/   등록부·CA·승인·outbox·감사 (aiohttp: TLS·mTLS·UI 소켓)
  nvr/nvr_server/             수집·재암호화·TESLA·구독 세션
  camera/camera_agent/        입력 처리(FFmpeg)·P2 송신
  manager/manager_agent/      P4 검증·로컬 재생 중계
  supervisor/supervisor/      게이트웨이·계정·토폴로지·프로세스 관리
  web/ui/                     React + TypeScript + Vite (4개 화면 + 재생 탭)
packages/protocol/nvrproto/   CBOR, AEAD/HPKE, PKI, TESLA, 봉투, 검증기, fMP4, Keychain
contracts/                    OpenAPI, WebSocket 메시지 스키마, 고정 시험 벡터
tests/{unit,integration,e2e,acceptance}/
scripts/                      nvrctl.py(doctor/setup/up/down/reset), 시험 영상 생성, bench
var/ (git 제외, 0700)         db/ pki/ run/ log/ assets/ agents/ secrets/
config/system.json            비밀 아닌 설정(ID, 포트, CA 지문, 체인 매개변수)
```

## 5. 기술 스택

| 영역 | 선택 | 비고 |
|---|---|---|
| 언어/런타임 | Python 3.12 (uv), Node 20 + pnpm | `make doctor`가 버전·FFmpeg 빌드·코덱을 출력 |
| 암호 | pyca/cryptography 51 (OpenSSL 3.5): AES-256-GCM, HMAC-SHA-256, SHA-256, X25519, Ed25519, ECDSA P-256, X.509, HPKE(RFC 9180) | 자체 암호 구현 없음 |
| 인코딩 | cbor2 (canonical) + 재인코딩 일치 검사 | RFC 8949 §4.2 결정적 인코딩 |
| 서버 | aiohttp (mTLS·WebSocket·클라이언트), FastAPI + Uvicorn (게이트웨이) | Python `ssl`은 0-RTT 미지원 |
| DB | SQLite WAL | security.db, nvr.db, supervisor.db |
| 비밀 저장 | macOS Keychain (`keyring` macOS 백엔드) | 서비스명 `com.securenvr` |
| 영상 | FFmpeg 7.1 (libx264, VP8 디코더), MSE | fMP4 frag_keyframe, GOP 3 |
| 웹 | React 18 + TypeScript + Vite | 외부 UI 라이브러리 없음 |
| 시험 | pytest, pytest-asyncio, Playwright(Python, Chrome 채널) | |

## 6. 시계와 시간

- TESLA 판정은 모든 네이티브 프로세스가 공유하는 `time.monotonic_ns()`(macOS `mach_absolute_time`)만 사용한다. 브라우저 시각·UTC·PTS는 판정에 쓰지 않는다.
- `captureMs`, 감사 시각 등 표시용 시각은 UTC Unix ms.
- 절전 감지: 1초마다 `monotonic_ns`와 `clock_gettime_ns(CLOCK_MONOTONIC)`(절전 포함) 증가량을 비교해 1초 이상 차이 나면 NVR은 발행을 멈추고 새 체인·시청 키를 만들며, Manager는 대기열을 폐기하고 재동기화한다.

## 7. 확장성·성능 설계

- NVR은 조각당 봉투를 한 번만 만들고 모든 활성 구독자에게 같은 바이트를 복제한다.
- 구독자마다 제어 큐(우선)와 데이터 큐를 분리한 송신 작업을 두어 느린 구독자가 수집·다른 구독자를 막지 않는다. 데이터 큐는 마감(D_i) 지난 봉투를 버린다.
- Manager 검증 대기 한도: 500ms, 채널당 8건, Manager당 32 MiB. 재생 대기열은 브라우저 연결당 3개 미디어 조각.
- 체인 생성(L=72,000, 약 0.3초)과 BOOT 기준점 확인은 스레드 풀에서 실행한다.

## 8. v1.1 동적 구성·대시보드 분리·데모 자동화

기존 구조(Supervisor 게이트웨이 + unix 소켓 백엔드, 토폴로지 서비스, P1~P5)를 그대로 쓰고 그 위에 다음을 더했다.
암호 프로토콜은 바꾸지 않았다(§8.4).

```mermaid
flowchart LR
  subgraph Chrome["실행기 Chrome (임시 프로필, CDP 파이프, DEMO_MODE만)"]
    W0["Security :3000"]; W1["Camera 01 :3201"]; W2["Manager 01 :3301"]; Wn["…"]
  end
  NVRW["NVR 관제 :3100 (운영자 브라우저)"]
  subgraph SUP["Supervisor"]
    L["대시보드 리스너 (포트마다 HTTPS, 127.0.0.1)"]
    GW["게이트웨이 앱 (하나)<br/>View = 요청 포트의 대시보드"]
    REG["인스턴스 레지스트리<br/>topology → camera-NN / manager-NN"]
    HUB["이벤트 허브<br/>CAMERA_* 즉시 SSE, 이벤트 로그"]
    MON["시스템 감시기 (1초)"]
    ORC["데모 오케스트레이터<br/>Start / Stop / Reset"]
    LAU["창 실행기"]
    ACC["데모 계정·1회용 티켓"]
  end
  CAM["Camera 에이전트 × N<br/>상태 기계 + /events"]
  NVRW & W0 & W1 & W2 --> L --> GW
  GW --> REG & HUB & ORC
  ORC --> LAU --> Chrome
  CAM -- "WS /events (unix)" --> HUB
  MON --> HUB
```

### 8.1 인스턴스와 포트

- 대시보드 = `(kind, index, instanceId, port, slot)`. Security·NVR은 고정, Camera·Manager는 `topology` 표의 실행 중인 행에서 매번 계산한다
  (`instances.DashboardRegistry`). 인스턴스 하나에 별도 코드가 없고, 추가·제거는 같은 경로를 탄다.
- 포트 리스너(`instances.DashboardListeners`)는 레지스트리와 대조해 필요한 포트만 연다. 토폴로지 작업이 끝날 때마다
  `after_topology_change()`가 제거된 대시보드의 세션 회수 → 리스너 대조 → 제거된 인스턴스 창 닫기 → 에이전트 이벤트 연결·화면 연결 정리 →
  데모 계정 동기화(없어진 인스턴스의 계정 비활성화·세션 회수)를 한다.
  증가는 기존 인스턴스(ID·등록·키·스트림)를 건드리지 않고, 감소는 가장 큰 번호부터 송신 중지 → 에이전트 정상 종료(등록 자진 폐기)
  → 리스너 종료 순서다. 다른 스트림은 끊기지 않는다(시험 3에서 Camera 01의 stateVersion 불변, NVR 수신 5조각/s 유지 확인).
- 구성(개수·창 배치)은 `supervisor.db`(topology, preferences)에 남아 재기동 후 복원된다. 한도·기본값·포트는 `.env`(`settings.py`).

### 8.2 세션 격리와 자동 로그인

- 요청이 들어온 포트로 `View`(어느 대시보드인지)를 정하고, 쿠키 이름 `__Host-nvr-i-<key>`와 세션 레코드의 `dashboard` 키를 함께 검사한다.
  localhost 쿠키는 포트끼리 공유되지만, 다른 대시보드의 쿠키는 이름이 달라 쓰이지 않고 이름을 바꿔 보내도 세션의 대시보드 키가 맞지 않아 거부된다.
- 계정 바인딩: `camera_NN`은 Camera NN만, `manager_NN`은 자기 Manager만, `nvr_admin`·`security_admin`은 각 슬롯. 역할 검사·CSRF·멱등 키는 그대로다.
- 데모 계정은 인스턴스가 생길 때 만들어지고(무작위 비밀번호, scrypt, 원문은 0600 `var/secrets/demo-credentials.json`), 인스턴스가 없어지거나
  `DEMO_MODE=false`면 비활성화되고 세션이 회수된다. 영구 계정(`secadmin`, `nvrop`, `camop`, `viewer-*`)은 건드리지 않는다.
- 자동 로그인: 실행기가 창마다 그 대시보드에 묶인 1회용 티켓(60초, 서버에는 해시만)을 만들 때 먼저 데모 계정 비밀번호를 scrypt로 실제
  검증한다. 창은 `https://localhost:<port>/#login-ticket=<token>`으로 열리고, 화면이 fragment를 지운 뒤 `POST /v1/auth/ticket`으로 일반
  로그인과 같은 세션(역할·범위·CSRF)을 받는다. 데모 모드에서 `DEMO_AUTOFILL`은 기본 켜짐이라, 주소를 직접 열면 로그인 폼이 같은 출처 `GET /v1/demo/autofill`로 값을 채우고 제출한다. `DEMO_AUTOFILL=false`이면 채우지 않는다.

### 8.3 Camera 스트림 상태와 동기화

```mermaid
stateDiagram-v2
  [*] --> IDLE
  IDLE --> READY: 입력 선택
  READY --> PLAYING: 송신 시작 ∧ 재생 중 ∧ 첫 UPACK
  PLAYING --> PAUSED: 플레이어 pause / NVR 일시 정지
  PAUSED --> PLAYING: 플레이어 play / NVR 재개 (새 스트림)
  PLAYING --> ENDED: 반복 해제 파일 끝 / YouTube 종료
  PLAYING --> DISCONNECTED: Camera 화면 닫힘(유예 3초) / NVR 연결 끊김
  DISCONNECTED --> PLAYING: 화면 다시 열림 (같은 위치, 새 스트림)
  PLAYING --> STOPPED: 송신 중지
  PAUSED --> STOPPED: 송신 중지
  STOPPED --> PLAYING: 송신 시작 (명시적)
  PLAYING --> ERROR: 입력 오류
```

- 에이전트는 사실(등록, NVR 연결, 입력, 재생 시계 `PlaybackClock`, 송신 허용 `transmission`, 화면 연결 `presence`)을 따로 보관하고
  표시 상태는 `effective_state()`로 계산한다. 상태가 바뀔 때마다 `stateVersion`이 엄격히 증가하고 `/events`로 즉시 나간다.
- 일시 정지·재개는 송신 허용을 바꾸지 않으므로 Stop을 덮어쓰지 않는다. Stop 뒤에는 Start만 송신을 다시 연다.
- MP4: Camera 화면의 원본 `<video controls>`(적용된 입력일 때만 연결)가 play/pause/seeked/ended/error를 `POST /playback`으로 보낸다.
  다른 화면(NVR 관제, 같은 카메라의 두 번째 창)이 바꾼 상태는 이벤트로 받아 플레이어를 따라 움직이되, 그렇게 스스로 낸 play/pause는
  보고하지 않고 에이전트의 현재 위치(새로 조회)로 맞춘다. 그래서 여러 창이 열려 있어도 운영자 조작만 에이전트를 움직인다.
- YouTube: 재생 탭 플레이어 상태 → BroadcastChannel → Camera 화면 → 캡처 소켓 텍스트 `pause|resume|ended`. NVR 쪽 명령은 반대로
  `{"type":"control"}`로 플레이어를 조작한다. 재개마다 새 MediaRecorder(완전한 WebM) → 새 FFmpeg → 새 P2 스트림.
- 전파: 에이전트 `/events` → 게이트웨이 이벤트 허브 → 모든 화면 SSE `stream` 이벤트(1초 상태 주기와 별도). 측정값은 TEST_REPORT §8.
- Manager 화면은 `PAUSED/STOPPED/ENDED/DISCONNECTED`일 때 마지막 프레임 위에 상태를 표시하고(NVR의 `CHANNEL_RESET`은 대기열만 비우고
  브라우저 플레이어는 유지), 타일별 "이 화면 일시 정지"는 그 화면의 표시만 멈춘다(수신·검증·다른 Manager는 계속).

### 8.4 일시 정지/재개와 암호 상태

| 시점 | Camera | NVR | Manager |
|---|---|---|---|
| 일시 정지 | 송신 작업 취소 → 대기 중 조각 폐기 → `STREAM_CLOSE(reason="PAUSED")` → FFmpeg 종료. 이후 봉인·전송 없음 | 채널 초기화(그 streamID의 대기 조각 폐기), Manager에 `CHANNEL_RESET` | 그 카메라의 미인증 대기열 폐기. 이미 받은 조각은 TESLA 공개(2구간 뒤)로 정상 검증 |
| 정지 중 | 제어 연결 유지(상태 보고, ACK) | TESLA 체인 구간·공개, 시청 세션·임대 계속 | BOOT 상태·키 유지, 다른 카메라 계속 |
| 재개 | `STREAM_OPEN` → 새 streamID·새 K_up(UPKEY) → seq 0부터, FFmpeg `-ss <위치>` | 새 스트림 검증, 새 init 전달 | 같은 코덱이면 같은 플레이어에 이어 붙임 |

P2는 원래 "새 스트림마다 새 streamID·K_up·seq 0"이므로 nonce(`0x00000001‖seq`)가 같은 키로 반복되지 않는다. 이미 공개된 TESLA 키는
새 데이터 인증에 쓰이지 않는다(정지 중에도 구간은 계속 증가). 바뀐 것은 `STREAM_CLOSE` 사유 값(`PAUSED`, `SEEK`, `DISCONNECTED`,
`STOPPED`, `ENDED`, `LOOP`) 뿐이며 형식·검증 규칙은 같아서 이전 버전 NVR과도 호환된다(`contracts/ws-messages.md`).

### 8.5 창 실행기와 데모 오케스트레이터

- 실행기(`launcher.py`): 전용 Chrome 하나를 임시 프로필로 띄우고 `--remote-debugging-pipe`로만 제어한다(디버깅 포트 없음).
  요청은 NVR 세션(nvr 역할, Origin·CSRF·멱등 키)만 할 수 있고, 클라이언트는 대시보드 키만 고른다. 열 수 있는 주소는 레지스트리가 만든
  `https://<DASHBOARD_HOST>:<port>/`뿐이며 셸 명령·인자·URL을 받지 않는다. 창 ↔ 대시보드는 열린 탭의 host:port로 대응해 중복 없이
  `EXISTING`(이미 열림·로그인됨), `RELOADED`(세션이 끝나 새 티켓으로 다시 엶), `OPENED`(닫혔던 창)로 처리한다. NVR 창은 Launch All에서 제외된다.
  TLS는 UI 인증서 공개키 하나만 고정해 검증한다(시스템 신뢰 변경 없음). 창 배치(Auto/2×2/3×2/3×3)는 CDP `Browser.setWindowBounds`로 하며
  화면 크기를 읽지 못하면 1440×875 기준으로 배치한다. Chrome은 창 폭을 500 px 미만으로 줄이지 않으므로, 칸이 그보다 좁으면 폭 500 px로
  두고 열 간격을 줄여 마지막 열이 화면 끝에 맞게 겹쳐 놓는다. 새로 연 창은 열 때 자동 배치되고, 응답에는 요청 경계와 Chrome이 돌려준 실제 경계가 함께 있다.
- 데모 모드에서 실행기를 쓸 수 없으면(`DEMO_BROWSER` 경로에 Chrome 없음) NVR 화면이 `POST /v1/system/tickets`로 받은 주소를 직접
  `window.open`한다(클릭 시점에 빈 창을 먼저 열어 팝업 차단을 피하고, 막힌 창은 화면에 보고). 운영 모드에는 실행기·티켓이 없다.
- 오케스트레이터(`orchestrator.py`) Start: 구성 적용 → 서비스 확인 → 대시보드·데모 계정 준비 → 창 열기 → NVR 등록 → Camera 등록·배정 →
  Manager 등록·권한·접속 → 기본 영상 적재(없으면 그 카메라만 보고하고 계속) → 송신 시작 → Manager 수신·복호·TESLA 검증. 승인은
  `DEMO_AUTO_APPROVE=true`일 때 Security API로 사유("데모 자동 승인")와 함께 기록된다. 이미 된 단계는 건너뛴다.
  Stop: 송신 중지 → FFmpeg 0·송신 스트림 0 확인(구성·NVR 창 유지). Reset: Stop → 계수·지연 표본 초기화 → 데모 세션·티켓 무효화 →
  시청 키 교체(g+1) → 기본 구성 복원. 영구 계정·등록·인증서·업로드 영상은 지우지 않는다.
