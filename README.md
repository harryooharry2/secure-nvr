# Secure NVR (macOS 로컬 개발)

PRD v2.1의 Secure NVR을 한 대의 Mac에서 실제 프로세스로 실행한다. Camera 에이전트가 MP4 파일 또는 승인된 YouTube 재생 탭을
H.264 720p·15 fps·200 ms fMP4로 만들고 AES-256-GCM(P2)으로 NVR에 보낸다. NVR은 검증한 조각만 재생하고,
TESLA 해시 체인 인증(Δ = 50 ms, 공개 지연 d = 2, L = 72000)과 AES-256-GCM(P4)으로 승인된 Manager에 재전송한다.
영상별 전자서명은 쓰지 않는다. 모든 구간은 TLS 1.3/mTLS이며 개인키는 macOS Keychain에 있다.

| 문서 | 내용 |
|---|---|
| [PRD.md](PRD.md) | 요구사항 원문 |
| [ARCHITECTURE.md](ARCHITECTURE.md) | 프로세스·포트·데이터 흐름 |
| [API_CONTRACTS.md](API_CONTRACTS.md), [contracts/](contracts/) | REST·WebSocket·SSE·P1~P5 메시지, v1.1 시스템·데모 API, `contracts/openapi.json` |
| [SECURITY.md](SECURITY.md) | 위협 모델, 키 수명, 비밀 처리, 데모 모드·세션 격리(§11) |
| [DEMO_GUIDE.md](DEMO_GUIDE.md) | v1.1 데모: 개수 구성, 대시보드 자동 실행·로그인, 시작·중지·초기화 |
| [TASKS.md](TASKS.md) | 작업 상태와 변경 기록 |
| [TEST_REPORT.md](TEST_REPORT.md) | AT-01~23 결과, v1.1 시험 1~12, 성능, 미실행 항목 |

## 1. 요구 환경

- Apple Silicon Mac, macOS 13 이상, 메모리 16 GB 이상 (시험 기기: MacBookPro18,2 M1 Max 32 GB, macOS 27.2.1)
- Google Chrome (MSE 재생과 탭 캡처의 기준 브라우저)
- [uv](https://docs.astral.sh/uv/) — Python 3.12와 의존성을 프로젝트 `.venv`에 설치한다
- FFmpeg/ffprobe (libx264 인코더, VP8 디코더): `brew install ffmpeg`
- Node 20 이상과 pnpm 9 (웹 UI 빌드)
- 127.0.0.1의 포트 8443(UI), 9443(등록), 9444(Security mTLS), 9543(NVR mTLS), 대시보드 3000, 3100, 3201~3216, 3301~3316
  (구성한 개수만큼만 연다)

```bash
make doctor     # macOS·Python·FFmpeg·Node/pnpm·Keychain·포트 점검
```

## 2. 설치

```bash
make setup
```

의존성 설치(`uv sync --frozen`), 웹 UI 빌드, 로컬 CA와 Security·UI 인증서 생성, 720p 시험 영상 3개(`var/samples`) 생성을
한 번에 한다. 개인키는 macOS Keychain에 저장되므로 처음에는 Keychain 접근 확인 창이 뜰 수 있다.
끝나면 로컬 CA 지문(SHA-256)과 신뢰 설정 방법을 출력한다.

## 3. HTTPS 신뢰 (직접 설정)

이 프로젝트는 시스템 신뢰 저장소를 자동으로 바꾸지 않고 TLS 검증을 끄는 옵션도 두지 않는다. 브라우저 경고 없이 쓰려면
로컬 CA를 직접 확인하고 신뢰한다.

1. 지문을 확인한다. `make setup`이 출력한 값과 같아야 한다.
   ```bash
   openssl x509 -in var/pki/ca.pem -noout -subject -fingerprint -sha256
   ```
2. 키체인 접근 앱에서 **로그인** 키체인을 선택하고 `파일 > 항목 가져오기`로 `var/pki/ca.pem`을 추가한다.
3. `Secure NVR Local CA` 항목을 열어 지문이 같은지 다시 확인하고 `신뢰 > 이 인증서 사용 시: 항상 신뢰`로 바꾼다.
4. Chrome을 다시 열고 `https://127.0.0.1:8443`에 접속한다.

시험이 끝나면 키체인 접근에서 같은 항목을 삭제한다. `make reset`은 로컬 CA를 새로 만들므로, 그 뒤에는 이전 항목을 지우고
새 CA를 다시 확인해야 한다. 자동 E2E 시험은 시스템 신뢰를 쓰지 않고 임시 브라우저 프로필에서 UI 인증서의 공개키
하나만 고정해 접속한다.

## 4. 실행과 종료

```bash
make dev        # 모든 프로세스를 백그라운드로 시작하고 대시보드 주소를 출력
make status     # 프로세스와 게이트웨이 상태
make down       # 모든 프로세스 종료 (등록·인증서·설정은 유지)
```

| 대시보드 | 주소 | 계정 |
|---|---|---|
| NVR Security Server | https://127.0.0.1:8443/security | `secadmin` |
| NVR Server | https://127.0.0.1:8443/nvr | `nvrop` |
| Camera | https://127.0.0.1:8443/camera | `camop` |
| NVR Manager | https://127.0.0.1:8443/manager | `lab`(실험 구성), Manager마다 `viewer-<id>` |
| 두 번째 Manager 창 | https://localhost:8443/manager | 출처가 달라 첫 창과 세션이 분리된다 |

v1.1부터 인스턴스마다 전용 대시보드 포트도 열린다(운영 모드에서도 같다). 계정은 위 표와 같다.

| 대시보드 | 주소 |
|---|---|
| Security Server | https://localhost:3000/ |
| NVR Server (관제: 개수 구성, 전체 상태, 이벤트 로그) | https://localhost:3100/ |
| Camera N (N = 1~16) | https://localhost:3200+N/ (예: Camera 01 → 3201) |
| Manager N (N = 1~16) | https://localhost:3300+N/ (예: Manager 01 → 3301) |

창 제목과 머리글에 인스턴스 이름·ID·상태가 표시된다. 같은 브라우저에서 여러 대시보드를 동시에 써도 세션이 섞이지 않는다
(대시보드마다 다른 쿠키 이름과 세션 바인딩, SECURITY.md §11.1).

`make down` 후 `make dev`로 다시 시작해도 등록, 인증서, 입력 설정은 유지된다. Camera는 자동으로 송신하지 않으므로
Camera 화면에서 `송신 시작`을 다시 누른다.

비밀번호는 `var/secrets/credentials.txt`(권한 0600)에 있다. 계정을 만들 때마다 한 줄씩 추가되므로 같은 계정은 마지막 줄이
유효하다. 제거된 Manager의 `viewer-<id>` 계정은 비활성화된다. 로그는 `var/log`에 있으며 개인키·AES 키·해시 체인 시드는
로그와 대시보드에 기록하지 않는다.

## 5. 데모 모드 (v1.1, 한 번에 시작)

```bash
make demo         # 데모 모드로 시작하고 NVR 관제 창(https://localhost:3100)을 연다
make demo-start   # 이어서 데모 시작까지
```

NVR 관제 화면에서 Camera·Manager 수(기본 2/2, 1~16)를 정하고 `데모 시작`을 누르면 모든 대시보드 창을 각자의 포트에 열어
1회용 티켓으로 로그인하고, 실제 등록·승인·키 교환·MP4 송신·TESLA 검증까지 진행한다. `데모 중지`, `데모 초기화`,
`모든 대시보드 열기`, `창 배치`도 이 화면에 있다. 데모 계정(`security_admin`, `nvr_admin`, `camera_NN`, `manager_NN`)의
비밀번호는 무작위로 만들어 `var/secrets/demo-credentials.json`(0600)에만 둔다. `.env`의 `DEMO_MODE=false`(기본)로
`make dev`를 쓰면 데모 기능이 모두 꺼진다. 자세한 절차와 설정은 [DEMO_GUIDE.md](DEMO_GUIDE.md).

## 6. 시연 흐름 (Camera 3대, Manager 2대)

1. `/security`에 `secadmin`으로 로그인해 둔다. 등록·시청 요청이 여기에 나타난다.
2. `/nvr`에 `nvrop`으로 로그인해 `등록 요청` → Security에서 `승인` → 등록 상태 `ACTIVE`, Camera 수신 `수신 중`.
3. `/camera`에 `camop`으로 로그인한다. 카메라마다:
   - `등록 요청` → Security에서 NVR을 지정해 `승인` → `ACTIVE`.
   - 입력 선택 `MP4 파일`에서 `var/samples/camera-<n>.mp4`를 올리고 `입력 적용` → `송신 시작` → `송신 중 (NVR ACK 수신)`.
4. `/nvr`에서 `9분할` → 검증된 세 채널이 재생된다.
5. `https://127.0.0.1:8443/manager`의 시청 영역에 첫 번째 Manager의 `viewer-<id>`로 로그인한다.
   `등록 요청`(Security 승인) → `시청 권한 요청`(Security 승인) → `NVR 연결` → `9분할`.
   두 번째 Manager는 `https://localhost:8443/manager`에서 자신의 `viewer-<id>`로 같은 절차를 따른다.
   타일마다 체인·HMAC·AEAD 상태와 화면 지연·표시율이 표시된다.
6. `/security`에서 한 Manager의 권한을 `회수`하면 그 Manager만 즉시 재생이 멈추고 다른 Manager는 계속 재생한다.
7. `/manager`의 실험 구성(`lab`)에서 Camera·Manager 수를 바꾸고 `변경 미리보기` → `적용`한다.

### YouTube 입력

`/camera`에서 `YouTube`를 고르고 재전송이 허가된 영상의 주소를 `입력 적용`한다. `재생 탭 열기`로 열린 전용 재생 탭에서
영상을 재생하고, `탭 공유 시작`에서 그 탭(`YouTube 재생 탭`)을 고른 뒤, 미리보기를 확인하고 `확인 후 송신 시작`을 누른다.
다른 탭이나 화면·창을 고르면 `WRONG_TAB`으로 거부된다. 탭 식별자(Capture Handle)는 시크릿 창에서 전달되지 않으므로
일반 Chrome 창을 쓴다. 공유를 끝내면 송신이 멈추고, 다시 보내려면 `재생 탭 열기`부터 새로 승인해야 한다.
재생 탭에서 일시 정지하면 송신이 멈추고(`PAUSED`, 공유는 유지), 다시 재생하면 새 스트림·새 키로 이어진다. 영상이 끝나면
`ENDED`로 송신을 끝낸다. 일시 정지가 아닌데 10초 넘게 입력이 오지 않으면 입력 정지로 공유를 끝낸다(`SHARE_ENDED`).

## 7. 시험

| 명령 | 내용 | 필요 조건 |
|---|---|---|
| `make test` | 단위·통합 시험 (실제 TLS 1.3/mTLS, AES-256-GCM, TESLA, FFmpeg, Keychain) | 없음 (실행 중인 시스템과 독립) |
| `make e2e` | 4개 대시보드와 AT 시험을 Chrome(headless)으로 실행. Camera 3대·Manager 2대 미만이면 실험 구성 API로 늘린다 | `make dev` |
| `make e2e-v11` | v1.1 시험 1~11 (개수 변경, 창 실행, 세션 격리, 일시 정지 동기화, 데모 제어, 운영 모드) | `DEMO_BROWSER_HEADLESS=true make demo` |
| `make perf-v11` | v1.1 시험 12: 1/1, 2/2, 4/4, 8/4 실측 (`test-results/perf-v11/`) | `make demo` |
| `make soak` | 9개 타일 60초 예열 + 10분 부하 (`SOAK_SECONDS`, `SOAK_WARMUP_SECONDS`) | `make dev`, `make e2e` 1회 |
| `make e2e-capture` | YouTube 탭 캡처 AT-04·AT-20. 사람이 공유 선택 창을 조작한다 | `make dev`, `make e2e` 1회, 인터넷 |
| `make e2e-at23` | MP4 2대 + YouTube 1대 60초 예열 + 10분(AT-23). 사람이 일반 Chrome 창에서 탭을 공유한다 | `make dev`, `make e2e` 1회, 인터넷 |
| `make bench` | 조각당 암호화·복호화·인증, TESLA 대기(d = 2와 3), 실제 전송 지연 | 실제 전송 절만 `make dev` (없으면 미실행으로 기록) |
| `make openapi` | 게이트웨이 경로에서 `contracts/openapi.json` 재생성 | 없음 |

결과는 `test-results/`(e2e, e2e-v11, perf-v11, soak, bench)에 남는다. YouTube 시험 절차는 [TEST_REPORT.md](TEST_REPORT.md)의
"YouTube 화면 공유 시험"을 따른다.

## 8. 초기화

```bash
make reset      # 삭제 대상(var/ 데이터, Keychain 항목)을 보여 주고 'reset'을 입력해야 진행
make setup
```

등록, 인증서, 계정, 업로드한 영상이 모두 지워진다. 로컬 CA를 신뢰해 두었다면 키체인 접근에서 이전 CA 항목도 삭제한다.
