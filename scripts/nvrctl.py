#!/usr/bin/env python3
"""Secure NVR control (macOS): doctor, setup, up, demo, down, status, reset, samples.

* Never changes system or browser trust settings and never disables TLS verification:
  the readiness check trusts only the local CA (var/pki/ca.pem) and checks the host name.
* Private keys are created in the macOS Keychain by `setup`; `reset` deletes exactly the
  Keychain items listed in var/keychain-index.json after an explicit confirmation.
"""

from __future__ import annotations

import argparse
import dataclasses
import http.cookiejar
import json
import os
import platform
import re
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "packages" / "protocol")] + [str(ROOT / "apps" / name) for name in
                                                         ("security", "nvr", "camera", "manager", "supervisor")]

from nvrproto.config import Paths, SystemConfig  # noqa: E402

UI_DIR = ROOT / "apps" / "web" / "ui"
SAMPLES_DIR_NAME = "samples"
READY_TIMEOUT_S = 120.0
STOP_TIMEOUT_S = 45.0
READY_MARK = "Secure NVR is up"
PORT_FIELDS = ("ui_port", "enroll_port", "security_mtls_port", "nvr_mtls_port")
FONT_CANDIDATES = ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Helvetica.ttc",
                   "/System/Library/Fonts/SFNSMono.ttf", "/Library/Fonts/Arial.ttf")
DASHBOARDS = (("NVR Security Server", "/security", "secadmin"), ("NVR Server", "/nvr", "nvrop"),
              ("Camera", "/camera", "camop"), ("NVR Manager", "/manager", "lab + viewer-<id>"))
ENV_FILE = ROOT / ".env"
ENV_EXAMPLE = ROOT / ".env.example"
DASHBOARD_WAIT_S = 30.0
NVR_DEMO_ACCOUNT = "nvr_admin"


# ---------------------------------------------------------------------- output helpers

def say(level: str, message: str) -> None:
    mark = {"ok": "\033[32m✔\033[0m", "warn": "\033[33m!\033[0m", "fail": "\033[31m✘\033[0m",
            "info": "\033[36m•\033[0m"}[level]
    print(f" {mark} {message}")


def die(message: str, code: int = 1) -> None:
    say("fail", message)
    sys.exit(code)


def paths() -> Paths:
    return Paths.default()


def default_config_fields() -> dict:
    return {f.name: f.default for f in dataclasses.fields(SystemConfig) if f.default is not dataclasses.MISSING}


def load_config(p: Paths) -> SystemConfig | None:
    return SystemConfig.load(p) if p.config_file.exists() else None


def run(argv: list[str], cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(argv, cwd=cwd, check=check, text=True, capture_output=True)


# ---------------------------------------------------------------------- process state

def supervisor_pid(p: Paths) -> int | None:
    """PID of a live Supervisor for this data root (validated by its command line), else None."""
    import psutil

    from supervisor.procman import is_our_process

    pid_file = p.run_dir / "supervisor.pid"
    try:
        pid = int(pid_file.read_text().strip())
        proc = psutil.Process(pid)
    except (OSError, ValueError, psutil.Error):
        return None
    if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE and is_our_process(proc, p.root):
        return pid
    return None


def tls_context(p: Paths) -> ssl.SSLContext:
    """Verification stays on: the local CA is the only anchor, and the host name must match."""
    context = ssl.create_default_context(cafile=str(p.ca_cert))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def gateway_config(p: Paths, config: SystemConfig, timeout_s: float = 3.0) -> dict | None:
    url = f"https://{config.host}:{config.ui_port}/v1/ui/config"
    try:
        with urllib.request.urlopen(url, context=tls_context(p), timeout=timeout_s) as response:
            return json.loads(response.read())
    except (OSError, ValueError):
        return None


def port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def load_settings():
    """v1.1 dashboard ports, limits and demo flags (environment, then .env, then defaults)."""
    from supervisor.settings import Settings, SettingsError

    try:
        return Settings.load()
    except SettingsError as exc:
        die(f"설정 오류 ({ENV_FILE.name} 또는 환경 변수): {exc}", 2)


def configured_instances(p: Paths) -> dict[str, list[int]]:
    """Camera/Manager slots the Supervisor will run (read-only view of its database)."""
    result: dict[str, list[int]] = {"camera": [], "manager": []}
    db_file = p.db_dir / "supervisor.db"
    if not db_file.exists():
        return result
    try:
        with sqlite3.connect(f"file:{db_file}?mode=ro", uri=True, timeout=2.0) as conn:
            rows = conn.execute("SELECT kind, slot_index FROM instances WHERE desired = 'RUNNING' "
                                "ORDER BY kind, slot_index").fetchall()
    except sqlite3.Error:
        return result
    for kind, index in rows:
        if kind in result:
            result[kind].append(int(index))
    return result


def dashboard_list(settings, p: Paths) -> list[tuple[str, int]]:
    instances = configured_instances(p)
    if not instances["camera"] and not instances["manager"]:
        instances = {"camera": list(range(1, settings.default_cameras + 1)),
                     "manager": list(range(1, settings.default_managers + 1))}
    rows = [("Security Server", settings.security_port), ("NVR", settings.nvr_port)]
    for kind, title in (("camera", "Camera"), ("manager", "Manager")):
        rows += [(f"{title} {index:02d}", settings.port_for(kind, index))
                 for index in instances[kind] if index <= settings.limits(kind)[1]]
    return rows


def print_urls(config: SystemConfig, p: Paths) -> None:
    settings = load_settings()
    host = settings.dashboard_host
    print()
    print("  대시보드 (Chrome 권장, 대시보드마다 별도 포트):")
    for title, port in dashboard_list(settings, p):
        print(f"    {title:<16} https://{host}:{port}/")
    print(f"    {'Console (8443)':<16} https://{config.host}:{config.ui_port}/  "
          f"(기존 통합 콘솔: {', '.join(path for _, path, _ in DASHBOARDS)})")
    print()
    if settings.demo_mode:
        print(f"  데모 모드: 켜짐 — 데모 계정 비밀번호 {p.secrets_dir / 'demo-credentials.json'} (0600)")
    print(f"  계정 비밀번호: {p.secrets_dir / 'credentials.txt'}")
    print(f"  로그: {p.log_dir}")
    print("  종료: make down")
    print()


# ---------------------------------------------------------------------- doctor

def doctor(strict: bool = True) -> bool:
    p = paths()
    problems = 0
    print("Secure NVR 환경 점검")

    if platform.system() != "Darwin":
        say("fail", f"macOS가 필요합니다 (현재 {platform.system()})")
        problems += 1
    else:
        version = platform.mac_ver()[0]
        major = int(version.split(".")[0]) if version else 0
        level = "ok" if major >= 13 else "fail"
        say(level, f"macOS {version} ({platform.machine()})")
        problems += level == "fail"

    if sys.version_info[:2] == (3, 12):
        say("ok", f"Python {platform.python_version()} ({sys.executable})")
    else:
        say("fail", f"Python 3.12 필요 (현재 {platform.python_version()}) — `uv sync`로 .venv를 만드세요")
        problems += 1

    ffmpeg, ffprobe = shutil.which("ffmpeg"), shutil.which("ffprobe")
    if ffmpeg and ffprobe:
        version = run([ffmpeg, "-hide_banner", "-version"], check=False).stdout.split("\n")[0]
        encoders = run([ffmpeg, "-hide_banner", "-encoders"], check=False).stdout
        decoders = run([ffmpeg, "-hide_banner", "-decoders"], check=False).stdout
        filters = run([ffmpeg, "-hide_banner", "-filters"], check=False).stdout
        say("ok", f"{version} ({ffmpeg})")
        for name, present, required in (("libx264 인코더", "libx264" in encoders, True),
                                        ("VP8 디코더 (YouTube 탭 캡처)", re.search(r"\bvp8\b", decoders) is not None, True),
                                        ("libvpx 인코더 (캡처 자동 시험)", "libvpx" in encoders, False),
                                        ("drawtext 필터 (시험 영상)", " drawtext " in filters, False)):
            if present:
                say("ok", name)
            else:
                say("fail" if required else "warn", f"{name} 없음")
                problems += required
    else:
        say("fail", "ffmpeg/ffprobe 없음 — `brew install ffmpeg`")
        problems += 1

    node, pnpm = shutil.which("node"), shutil.which("pnpm")
    built = (p.web_dist / "index.html").is_file()
    if node and pnpm:
        node_version = run([node, "--version"], check=False).stdout.strip()
        major = int(node_version.lstrip("v").split(".")[0] or 0)
        level = "ok" if major >= 20 else ("warn" if built else "fail")
        say(level, f"Node {node_version}, pnpm {run([pnpm, '--version'], check=False).stdout.strip()}")
        problems += level == "fail"
    else:
        level = "warn" if built else "fail"
        say(level, "Node 20+/pnpm 없음" + (" (UI는 이미 빌드됨)" if built else " — UI를 빌드할 수 없습니다"))
        problems += level == "fail"
    say("ok" if built else "warn", "웹 UI 빌드됨" if built else "웹 UI 미빌드 — `make setup`")

    try:
        import keyring
        from keyring.backends import macOS

        backend = keyring.get_keyring()
        if isinstance(backend, macOS.Keyring):
            say("ok", "macOS Keychain 사용 가능")
        else:
            say("fail", f"macOS Keychain 백엔드가 아닙니다 ({type(backend).__name__})")
            problems += 1
    except Exception as exc:  # keyring import or backend failure
        say("fail", f"Keychain 확인 실패: {exc}")
        problems += 1

    config = load_config(p)
    defaults = default_config_fields()
    host = config.host if config else defaults["host"]
    running = supervisor_pid(p) is not None
    for field in PORT_FIELDS:
        port = getattr(config, field) if config else defaults[field]
        if port_in_use(host, port):
            if running:
                say("ok", f"포트 {port} (실행 중인 Secure NVR)")
            else:
                say("fail", f"포트 {port}가 다른 프로그램에 사용 중입니다")
                problems += 1
        else:
            say("ok", f"포트 {port} 사용 가능")

    say("ok" if config else "warn", f"초기화됨 (NVR {config.nvr_id})" if config else "미초기화 — `make setup`")
    chrome = Path("/Applications/Google Chrome.app").exists() or Path("/Applications/Chromium.app").exists()
    say("ok" if chrome else "warn", "Chromium 계열 브라우저 설치됨" if chrome
        else "Chrome/Chromium 없음 — MSE·탭 캡처 기준 브라우저가 필요합니다")
    say("info", f"데이터 루트 {p.root}, 소켓 {p.socket_dir}")

    if problems:
        say("fail", f"필수 항목 {problems}개 실패")
    else:
        say("ok", "필수 항목 모두 통과")
    return problems == 0 or not strict


# ---------------------------------------------------------------------- setup

def build_ui() -> None:
    pnpm = shutil.which("pnpm")
    if pnpm is None:
        if (paths().web_dist / "index.html").is_file():
            say("warn", "pnpm이 없어 기존 UI 빌드를 사용합니다")
            return
        die("pnpm이 없어 UI를 빌드할 수 없습니다")
    say("info", "웹 UI 의존성 설치 (pnpm install --frozen-lockfile)")
    result = run([pnpm, "install", "--frozen-lockfile"], cwd=UI_DIR, check=False)
    if result.returncode != 0:
        die(f"pnpm install 실패:\n{result.stdout[-2000:]}{result.stderr[-2000:]}")
    say("info", "웹 UI 빌드 (tsc + vite build)")
    result = run([pnpm, "build"], cwd=UI_DIR, check=False)
    if result.returncode != 0:
        die(f"UI 빌드 실패:\n{result.stdout[-3000:]}{result.stderr[-2000:]}")
    say("ok", f"UI 빌드 완료: {paths().web_dist}")


def keychain(config: SystemConfig | None, p: Paths):
    from nvrproto.keystore import KeychainKeyStore

    service = config.keychain_service if config else default_config_fields()["keychain_service"]
    return KeychainKeyStore(service, p.keychain_index)


def initialize() -> SystemConfig:
    from security_server.bootstrap import initialize as bootstrap

    p = paths()
    result = bootstrap(p, keychain(load_config(p), p))
    config = result.config
    if result.created:
        say("ok", "로컬 CA, Security·UI 인증서 생성 (개인키는 macOS Keychain에 저장)")
    else:
        say("ok", "기존 설정·인증서·Keychain 키 일치 확인")
    say("info", f"NVR ID {config.nvr_id}")
    say("info", f"로컬 CA 지문 (SHA-256) {config.ca_fingerprint}")
    return config


def trust_instructions(p: Paths, config: SystemConfig) -> None:
    print()
    print("  브라우저 신뢰 설정 (자동으로 변경하지 않습니다 — 직접 확인 후 진행하세요):")
    print(f"    1. CA 인증서: {p.ca_cert}")
    print(f"       지문 확인: openssl x509 -in \"{p.ca_cert}\" -noout -fingerprint -sha256")
    print(f"       기대 값:   {config.ca_fingerprint}")
    print("    2. 키체인 접근 앱에서 '로그인' 키체인에 ca.pem을 추가하고, 지문이 같은지 확인한 뒤")
    print("       '이 인증서 사용 시: 항상 신뢰'를 선택합니다 (README 'HTTPS 신뢰' 절 참고).")
    print("    3. 시험이 끝나면 같은 항목을 키체인에서 삭제할 수 있습니다.")


def make_samples(p: Paths, count: int = 3, seconds: int = 20, force: bool = False) -> list[Path]:
    """720p H.264 test clips with the camera number, frame counter and timestamp burned in."""
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg is None:
        die("ffmpeg가 필요합니다")
    target_dir = p.var / SAMPLES_DIR_NAME
    target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    font = next((f for f in FONT_CANDIDATES if Path(f).exists()), None)
    outputs = []
    for index in range(1, count + 1):
        target = target_dir / f"camera-{index}.mp4"
        outputs.append(target)
        if target.exists() and not force:
            continue
        hue = (index * 97) % 360
        video_filter = f"hue=h={hue}"
        if font:
            text = (f"drawtext=fontfile={font}:fontsize=54:fontcolor=white:box=1:boxcolor=black@0.6:x=40:y=40:"
                    f"text='CAM {index}  frame %{{frame_num}}',"
                    f"drawtext=fontfile={font}:fontsize=40:fontcolor=yellow:box=1:boxcolor=black@0.6:x=40:y=120:"
                    f"text='t=%{{pts\\:hms}}'")
            video_filter = f"{video_filter},{text}"
        run([ffmpeg, "-hide_banner", "-loglevel", "error", "-y", "-f", "lavfi",
             "-i", f"testsrc2=size=1280x720:rate=30:duration={seconds}", "-vf", video_filter,
             "-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
             str(target)])
    say("ok", f"시험 영상 {count}개: {target_dir}" + ("" if font else " (글꼴이 없어 번호 표시 생략)"))
    return outputs


def setup(_args) -> None:
    if not doctor(strict=False):
        die("환경 점검 실패")
    print("\n설정")
    build_ui()
    p = paths()
    config = initialize()
    make_samples(p)
    trust_instructions(p, config)
    print("\n  다음 단계: make dev")


# ---------------------------------------------------------------------- up / down / status

def check_dashboard_ports(settings, p: Paths) -> None:
    """Security/NVR and the configured instances' ports must be free; other slots only warn."""
    needed = {port for _, port in dashboard_list(settings, p)}
    for port in settings.dashboard_ports():
        if port_in_use(settings.dashboard_host, port):
            if port in needed:
                die(f"대시보드 포트 {port}가 다른 프로그램에서 사용 중입니다 (lsof -nP -iTCP:{port} -sTCP:LISTEN)")
            say("warn", f"대시보드 포트 {port} 사용 중 — 그 번호의 인스턴스를 추가하면 리스너가 실패합니다")


def up(_args) -> None:
    start_system({})


def start_system(overrides: dict[str, str]) -> tuple[SystemConfig, Paths, bool]:
    """Starts the Supervisor unless it runs already; returns (config, paths, started_now)."""
    p = paths()
    config = load_config(p)
    if config is None:
        die("초기화되지 않았습니다. 먼저 `make setup`을 실행하세요")
    if not (p.web_dist / "index.html").is_file():
        die("웹 UI가 빌드되지 않았습니다. `make setup`을 실행하세요")
    pid = supervisor_pid(p)
    if pid is not None:
        say("ok", f"이미 실행 중입니다 (Supervisor pid {pid})")
        print_urls(config, p)
        return config, p, False
    for field in PORT_FIELDS:
        port = getattr(config, field)
        if port_in_use(config.host, port):
            die(f"포트 {port}가 사용 중입니다. `make status`로 확인하세요")
    os.environ.update(overrides)
    check_dashboard_ports(load_settings(), p)

    from supervisor.procman import python_path

    p.ensure()
    log_file = p.log_dir / "supervisor.log"
    offset = log_file.stat().st_size if log_file.exists() else 0
    console = open(p.log_dir / "supervisor.console.log", "ab")
    env = {**os.environ, "PYTHONPATH": python_path(ROOT), "PYTHONUNBUFFERED": "1"}
    process = subprocess.Popen([sys.executable, "-m", "supervisor", "--securenvr-home", str(p.root)],
                               cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=console, stderr=console,
                               start_new_session=True)
    console.close()
    say("info", f"Supervisor 시작 (pid {process.pid}) — Security, NVR, Camera·Manager 에이전트 기동 대기")

    deadline = time.monotonic() + READY_TIMEOUT_S
    while time.monotonic() < deadline:
        if process.poll() is not None:
            tail = (p.log_dir / "supervisor.console.log").read_text(errors="replace")[-3000:]
            die(f"Supervisor가 종료되었습니다 (코드 {process.returncode}).\n{tail}")
        log_text = ""
        if log_file.exists():
            with open(log_file, "rb") as handle:
                handle.seek(offset)
                log_text = handle.read().decode(errors="replace")
        if READY_MARK in log_text and gateway_config(p, config) is not None:
            say("ok", "Security Server, NVR Server, 게이트웨이 준비 완료 (TLS 검증: 로컬 CA)")
            print_urls(config, p)
            return config, p, True
        time.sleep(0.5)
    die(f"{READY_TIMEOUT_S:.0f}초 안에 준비되지 않았습니다. {log_file}를 확인하세요")
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------- demo

class DashboardClient:
    """HTTPS client for one dashboard origin: local-CA verification, its own cookie jar, CSRF + idempotency."""

    def __init__(self, p: Paths, origin: str) -> None:
        self.origin = origin
        self.csrf: str | None = None
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context(p)),
                                                  urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method: str, path: str, body: dict | None = None, timeout_s: float = 10.0) -> dict:
        headers = {"Accept": "application/json"}
        data = None
        if method != "GET":
            headers |= {"Content-Type": "application/json", "Origin": self.origin,
                        "Idempotency-Key": str(uuid.uuid4())}
            if self.csrf:
                headers["X-CSRF-Token"] = self.csrf
            data = json.dumps(body or {}).encode()
        request = urllib.request.Request(self.origin + path, data=data, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=timeout_s) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read()).get("message", "")
            except ValueError:
                detail = ""
            raise RuntimeError(f"{method} {path}: HTTP {exc.code} {detail}".strip()) from exc


def wait_dashboard(client: DashboardClient) -> dict:
    deadline = time.monotonic() + DASHBOARD_WAIT_S
    while True:
        try:
            return client.call("GET", "/v1/instance", timeout_s=3.0)
        except (OSError, RuntimeError):
            if time.monotonic() > deadline:
                die(f"{client.origin} 대시보드가 응답하지 않습니다. `make status`와 로그를 확인하세요")
            time.sleep(0.5)


def demo(args) -> None:
    """One command: core services in demo mode, then the NVR dashboard window (signed in by a ticket)."""
    if not ENV_FILE.exists() and ENV_EXAMPLE.exists():
        shutil.copyfile(ENV_EXAMPLE, ENV_FILE)
        os.chmod(ENV_FILE, 0o600)
        say("info", f"{ENV_FILE.name}를 {ENV_EXAMPLE.name}에서 만들었습니다 (비밀 값 없음, git 제외)")
    overrides = {} if "DEMO_MODE" in os.environ else {"DEMO_MODE": "true"}
    config, p, _started = start_system(overrides)
    settings = load_settings()
    client = DashboardClient(p, f"https://{settings.dashboard_host}:{settings.nvr_port}")
    identity = wait_dashboard(client)
    if not identity.get("demo", {}).get("mode"):
        die("Supervisor가 데모 모드가 아닌 상태로 실행 중입니다. `make down` 후 `make demo`를 실행하세요")
    credentials_file = p.secrets_dir / "demo-credentials.json"
    deadline = time.monotonic() + DASHBOARD_WAIT_S
    password = None
    while password is None:
        try:
            password = json.loads(credentials_file.read_text()).get(NVR_DEMO_ACCOUNT)
        except (OSError, ValueError):
            password = None
        if password is None:
            if time.monotonic() > deadline:
                die(f"데모 계정이 준비되지 않았습니다 ({credentials_file})")
            time.sleep(0.5)
    try:
        session = client.call("POST", "/v1/auth/login", {"slot": "nvr", "username": NVR_DEMO_ACCOUNT,
                                                          "password": password})
        client.csrf = session.get("csrfToken")
        del password
        result = client.call("POST", "/v1/system/launch", {"dashboards": ["nvr"]}, timeout_s=60.0)
        outcome = result.get("windows", {}).get("nvr", {})
        state = outcome.get("result", "?")
        say("ok" if state in ("OPENED", "EXISTING", "RELOADED") else "warn",
            f"NVR 대시보드 창: {state}" + (f" ({outcome['error']})" if outcome.get("error") else ""))
        if args.start:
            run_info = client.call("POST", "/v1/system/demo/start", {})
            say("ok", f"데모 시작 요청 (run {run_info.get('runId', '?')[:8]}) — 진행 상황은 NVR 대시보드에 표시됩니다")
    except RuntimeError as exc:
        die(f"NVR 대시보드를 열지 못했습니다: {exc}\n    직접 열기: {client.origin}/")
    finally:
        if client.csrf:
            try:
                client.call("POST", "/v1/auth/logout", {"slot": "nvr"})
            except (OSError, RuntimeError):
                pass
    print(f"  NVR 대시보드: {client.origin}/  — ‘데모 시작’ 또는 ‘모든 대시보드 열기’를 누르세요")


def down(_args) -> None:
    import psutil

    from supervisor.procman import terminate_leftovers

    p = paths()
    pid = supervisor_pid(p)
    if pid is None:
        say("info", "실행 중인 Supervisor가 없습니다")
    else:
        supervisor = psutil.Process(pid)
        supervisor.terminate()
        say("info", f"Supervisor(pid {pid}) 종료 요청 — 에이전트, NVR, Security 순서로 정리")
        # The pid file goes away just before the interpreter exits, so wait for the process itself.
        try:
            supervisor.wait(STOP_TIMEOUT_S)
        except psutil.TimeoutExpired:
            say("warn", "시간 안에 종료되지 않아 강제 종료합니다")
            supervisor.kill()
        except psutil.NoSuchProcess:
            pass
    leftovers = terminate_leftovers(p.root)
    if leftovers:
        say("warn", f"남은 서비스 프로세스 {leftovers}개 정리")
    say("ok", "중지 완료 (등록·인증서·설정은 유지됩니다)")


def status(_args) -> None:
    import psutil

    p = paths()
    config = load_config(p)
    if config is None:
        say("warn", "미초기화 — `make setup`")
        return
    pid = supervisor_pid(p)
    if pid is None:
        say("info", "중지됨")
        return
    say("ok", f"Supervisor 실행 중 (pid {pid})")
    registry = p.run_dir / "children.json"
    if registry.exists():
        children = json.loads(registry.read_text()).get("children", {})
        for name, child_pid in sorted(children.items()):
            alive = psutil.pid_exists(child_pid)
            say("ok" if alive else "fail", f"{name:<48} pid {child_pid}{'' if alive else ' (없음)'}")
    info = gateway_config(p, config)
    if info:
        say("ok", f"게이트웨이 응답 (NVR {info['nvrId']}, Δ={info['deltaMs']} ms, d={info['d']}, L={info['L']})")
    else:
        say("fail", "게이트웨이가 응답하지 않습니다")
    print_urls(config, p)


# ---------------------------------------------------------------------- reset

def reset(_args) -> None:
    p = paths()
    config = load_config(p)
    store = keychain(config, p) if p.keychain_index.exists() or config else None
    names = store.names() if store and p.keychain_index.exists() else []
    print("초기화 대상 (되돌릴 수 없습니다):")
    for path in (p.var, p.config_file, p.socket_dir):
        if path.exists():
            say("info", str(path))
    say("info", f"macOS Keychain 서비스 '{store.service if store else '-'}' 항목 {len(names)}개")
    for name in names:
        print(f"      - {name}")
    if not (p.var.exists() or p.config_file.exists() or names):
        say("ok", "삭제할 항목이 없습니다")
        return
    if not sys.stdin.isatty():
        die("확인 입력이 필요합니다. 터미널에서 직접 실행하세요")
    answer = input("\n모두 삭제하려면 'reset'을 입력하세요: ").strip()
    if answer != "reset":
        say("info", "취소했습니다")
        return
    down(None)
    for name in names:
        store.delete(name)
    for path in (p.var, p.socket_dir):
        shutil.rmtree(path, ignore_errors=True)
    p.config_file.unlink(missing_ok=True)
    say("ok", "초기화 완료. 다시 시작하려면 `make setup` 후 `make dev`")


# ---------------------------------------------------------------------- CLI

def main() -> None:
    parser = argparse.ArgumentParser(prog="nvrctl", description="Secure NVR control")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="check the macOS environment")
    commands.add_parser("setup", help="build the UI, create the local CA and certificates, make test videos")
    commands.add_parser("up", help="start everything and print the dashboard URLs")
    demo_parser = commands.add_parser("demo", help="start in demo mode and open the NVR dashboard window")
    demo_parser.add_argument("--start", action="store_true", help="also run Start Demo")
    commands.add_parser("down", help="stop all processes (enrollments are kept)")
    commands.add_parser("status", help="show process and gateway state")
    commands.add_parser("reset", help="delete all data and Keychain items after confirmation")
    samples = commands.add_parser("samples", help="(re)generate the 720p test videos")
    samples.add_argument("--force", action="store_true")
    args = parser.parse_args()

    if args.command == "doctor":
        sys.exit(0 if doctor() else 1)
    if args.command == "samples":
        make_samples(paths(), force=args.force)
        return
    {"setup": setup, "up": up, "demo": demo, "down": down, "status": status, "reset": reset}[args.command](args)


if __name__ == "__main__":
    main()
