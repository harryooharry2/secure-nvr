# 데모 안내 (v1.1)

NVR 관제 화면 하나에서 Camera·Manager 수를 정하고, 모든 대시보드를 각자의 포트에 열어 자동 로그인하고, 실제 등록·키 교환·암호화
송신·TESLA 검증까지 한 번에 시작한다. 데모 모드도 암호화·인증·승인을 생략하지 않는다(로그인은 실제 계정, 등록은 P1, 영상은 P2·P4).

## 1. 준비 (처음 한 번)

```bash
make doctor     # macOS, Python, FFmpeg, Node/pnpm, Keychain, 포트 점검
make setup      # 의존성, UI 빌드, 로컬 CA·인증서, 시험 영상 var/samples/camera-{1,2,3}.mp4
```

브라우저 경고 없이 NVR 관제 화면을 쓰려면 README §3대로 로컬 CA를 직접 신뢰한다(자동으로 바꾸지 않는다).
대시보드 창을 여는 실행기 Chrome은 UI 인증서 공개키만 고정해 검증하므로 이 설정과 무관하게 동작한다.

## 2. 시작

```bash
make demo         # 핵심 서비스(Security, NVR, 게이트웨이, 에이전트)를 데모 모드로 시작하고 NVR 관제 창을 연다
make demo-start   # 위와 같고, 이어서 Start Demo까지 실행
```

- `.env`가 없으면 `.env.example`을 복사한다(비밀 값 없음, git 제외). `make demo`는 그 실행에만 `DEMO_MODE=true`를 쓰며 `.env`는 바꾸지 않는다.
- 출력에 모든 대시보드 주소와 데모 계정 비밀번호 파일(`var/secrets/demo-credentials.json`, 0600)이 나온다. 비밀번호는 화면·로그에 출력하지 않는다.
- 종료: `make down` (등록·인증서·구성은 유지).

| 대시보드 | 주소 | 데모 계정 |
|---|---|---|
| Security Server | https://localhost:3000/ | `security_admin` |
| NVR Server (관제) | https://localhost:3100/ | `nvr_admin` |
| Camera N | https://localhost:320N/ (N = 1…16 → 3201…3216) | `camera_NN` |
| Manager N | https://localhost:330N/ (3301…3316) | `manager_NN` |

각 창의 제목·머리글에 인스턴스 이름·짧은 ID와 등록·연결·스트림 상태가 표시된다. 기존 통합 콘솔(https://127.0.0.1:8443)도 그대로 쓸 수 있다.

## 3. NVR 관제 화면에서

1. **System Configuration**: Camera·Manager 수(−/+ 또는 입력, 1~16, `.env`로 한도 변경), 창 배치를 고르고 `구성 적용`.
   늘리면 기존 인스턴스는 그대로 두고 새 인스턴스만 만든다. 줄이면 번호가 큰 것부터 제거한다: 에이전트가 자기 인증서로 등록 폐기를 요청
   (Security 폐기, NVR 권한 회수·키 교체) → 프로세스 종료 → 그 대시보드의 세션 회수 → 포트 닫기 → 창 닫기 → 데모 계정 비활성.
   남는 인스턴스의 송신은 끊기지 않는다. 구성은 재시작 후에도 유지된다.
2. **Start Demo**: 구성 적용 → 서비스 확인 → 대시보드·데모 계정 → 창 열기(자동 로그인) → NVR·Camera 등록과 배정 → Manager 등록·시청 권한·접속 →
   기본 영상 적재 → 송신 → Manager의 복호·TESLA 검증 확인. 단계별 결과가 화면에 나온다. 기본 영상이 없는 카메라는 보고하고 나머지는 계속한다
   (`make samples`로 다시 생성, 또는 `.env`의 `DEMO_VIDEO_SOURCES`).
3. **Launch All Dashboards**: Security와 모든 Camera·Manager 창을 연다(NVR 창은 다시 열지 않는다). 이미 열린 창은 그대로(`EXISTING`),
   닫힌 창만 다시 열고(`OPENED`), 로그아웃된 창(예: Reset 뒤)은 새 티켓으로 다시 로그인한다(`RELOADED`). 포트가 열려 있지 않은
   대시보드는 `UNAVAILABLE`, Chrome이 창을 만들지 못하면 `FAILED`로 표시되고 나머지는 계속 연다.
4. **Arrange**: Auto Grid(기본), 2×2, 3×2, 3×3. 실행기 Chrome 안의 창만 CDP로 배치하므로 macOS 손쉬운 사용·화면 기록 권한이 필요 없다.
   화면 크기를 읽지 못하면 1440×875 기준으로 배치한다. 새로 연 창은 자동으로 배치된다. Chrome 창은 폭 500 px보다 좁아지지 않으므로
   칸이 좁으면(예: 1440 px 화면의 3열) 창이 조금씩 겹친다.
5. **Camera 표**: 열기, 시작, 일시 정지, 재개, 중지, 재연결. **Manager 표**: 열기, 연결, 해제, 재연결.
6. **Stop Demo**: 모든 송신을 멈추고 FFmpeg·송신 스트림이 0인지 확인한다. 구성과 NVR 관제 창은 남는다.
7. **Reset Demo**(확인 대화상자): Stop → 계수·지연 표본 초기화 → 데모 세션·티켓 무효화(이 NVR 세션은 유지) → 시청 키 교체(g+1) → 기본 구성(2/2) 복원.
   영구 계정·등록·인증서·Keychain 키·업로드 영상은 지우지 않는다.

이벤트 로그(최신순, 수준 필터)에 구성 변경, 창, 로그인, 등록, 스트림 상태(`CAMERA_STREAM_*`)가 나오며 키·비밀번호·티켓은 나오지 않는다.

## 4. 일시 정지·재개 시연

- Camera N 창의 **원본 재생** 플레이어에서 일시 정지 → 즉시 송신이 멈춘다(NVR 수신 0, Camera FPS 0). Manager 화면은 마지막 프레임 위에 `PAUSED`를 표시한다.
  재생 → 그 위치부터 새 스트림(새 키)으로 다시 보낸다. 탐색하면 그 위치부터 새 스트림으로 보낸다. 반복을 끈 영상이 끝나면 `ENDED`.
- NVR 관제의 Camera 표 `일시 정지`/`재개`도 같다(모든 화면에 적용). 같은 카메라 창이 여럿이어도 사람이 조작한 창만 송신을 움직이고 나머지는 따라간다.
- Manager 타일의 `이 화면 일시 정지`는 그 Manager 화면의 표시만 멈춘다(Camera와 다른 Manager는 계속).
- Camera 창을 닫으면 3초(`DEMO_DISCONNECT_GRACE_S`) 뒤 `DISCONNECTED`로 송신이 멈추고, Launch All로 다시 열면 이어서 보낸다.
- YouTube 입력: 재생 탭 플레이어의 일시 정지·재생·종료가 같은 방식으로 송신을 멈추고 다시 연다(재생할 때마다 새 녹화 → 새 스트림).

## 5. 창 열기 방식과 권한

| 방식 | 언제 | 필요한 것 |
|---|---|---|
| 실행기 Chrome (기본) | `DEMO_BROWSER`에 Chrome이 있을 때 | 없음. Supervisor가 임시 프로필 Chrome을 띄워 창을 연다(디버깅 포트 없음, 파이프 제어) |
| 화면 없는 실행기 | `DEMO_BROWSER_HEADLESS=true make demo` | 없음. 자동 시험·원격 실행용(창이 보이지 않음) |
| 팝업 대체 | 실행기를 쓸 수 없을 때 | NVR 관제 창이 직접 `window.open`. Chrome 주소창의 팝업 차단 아이콘에서 `https://localhost:3100`의 팝업을 허용. 배치(Arrange)는 지원하지 않는다 |

## 6. 운영 모드

`.env`의 `DEMO_MODE=false`(기본)로 `make dev`를 쓰면 데모 계정 비활성, 자동 로그인·자동 입력 없음, 데모·창 실행기 API 404, 실행기 없음.
대시보드 포트와 구성 변경, Camera·Manager 조작은 그대로 쓸 수 있으며 영구 계정(`secadmin`, `nvrop`, `camop`, `viewer-*`)으로 로그인한다.

## 7. 설정 (`.env`, `.env.example` 참고)

| 변수 | 기본 | 설명 |
|---|---|---|
| `DEMO_MODE` | false | 데모 기능 전체 |
| `DEMO_AUTO_LOGIN` | true | 실행기가 연 창을 1회용 티켓으로 로그인 |
| `DEMO_AUTOFILL` | true (데모 모드) | 주소를 직접 열어도 그 대시보드의 데모 계정으로 폼을 채우고 로그인한다. 같은 컴퓨터의 다른 프로그램이 데모 비밀번호를 얻을 수 있으므로 공유 컴퓨터에서는 `false`로 끈다 |
| `DEMO_AUTO_APPROVE` | true | 데모 등록·시청 요청 자동 승인(감사 기록에 사유 포함) |
| `DEFAULT_CAMERA_COUNT`, `DEFAULT_MANAGER_COUNT` | 2, 2 | 기본 구성·Reset 후 구성 |
| `CAMERA_COUNT_MIN/MAX`, `MANAGER_COUNT_MIN/MAX` | 1, 16 | 개수 한도(1~16) |
| `DASHBOARD_HOST` | localhost | `localhost` 또는 `127.0.0.1`만 |
| `*_DASHBOARD_PORT`, `*_PORT_BASE` | 3000, 3100, 3200, 3300 | 포트 |
| `DEMO_VIDEO_SOURCES`, `DEMO_VIDEO_LOOP` | 시험 영상 3개, true | Camera N의 기본 영상(목록 반복) |
| `DEMO_WINDOW_LAYOUT` | auto | auto, 2x2, 3x2, 3x3 |
| `DEMO_BROWSER`, `DEMO_BROWSER_HEADLESS` | Chrome 경로, false | 실행기 |
| `DEMO_DISCONNECT_GRACE_S` | 3 | Camera 창이 닫힌 뒤 송신을 멈추기까지(새로고침은 유예 안에 다시 연결) |

## 8. 문제 해결

| 증상 | 원인·조치 |
|---|---|
| `make demo`가 포트 사용 중으로 멈춤 | 다른 프로그램이 3000/3100/32xx/33xx를 사용. 그 프로그램을 끄거나 `.env`에서 포트 변경 |
| 창이 열리지 않음(`UNAVAILABLE`) | 그 인스턴스의 리스너·에이전트가 아직 시작 전이거나 실패. 관제 화면 표의 리스너 상태와 `var/log` 확인 후 Launch All |
| `기본 영상 없음` | `make samples` 또는 `DEMO_VIDEO_SOURCES` 경로 확인 |
| 자동 로그인 실패 표시 | 티켓 만료(60초)·재사용. Launch All이 새 티켓으로 다시 연다. 직접 로그인해도 된다 |
| 로그아웃 후 자동 로그인되지 않음 | 의도된 동작. 직접 로그아웃한 창은 자동 입력을 켜도 폼만 채우고 제출하지 않는다. Launch All은 새 티켓으로 다시 로그인한다 |

## 9. 시험

```bash
DEMO_BROWSER_HEADLESS=true make demo
make e2e-v11      # 시험 1~11 (시험 11은 운영 모드로 재기동했다가 데모 모드로 되돌림)
make perf-v11     # 시험 12: 1/1, 2/2, 4/4, 8/4 실측 → test-results/perf-v11/
```

결과와 미실행 항목은 TEST_REPORT.md §8.
