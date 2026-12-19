"""Local runtime settings (v1.1): dashboard ports, instance limits and demo flags.

Precedence: process environment, then the repository's `.env` file (git-ignored), then the
defaults below. Only non-secret values live here. Demo passwords are generated per
installation into var/secrets (0600) and are never read from the environment or `.env`.
Demo mode is off unless DEMO_MODE is set; with it off, autofill, auto-login, demo accounts,
login tickets, the demo endpoints and the window launcher are all disabled.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

ROOT = Path(__file__).resolve().parents[3]
ENV_FILE = ROOT / ".env"
HARD_MIN, HARD_MAX = 1, 16
LAYOUTS = ("auto", "2x2", "3x2", "3x3")
KINDS = ("camera", "manager")
TRUE, FALSE = ("1", "true", "yes", "on"), ("0", "false", "no", "off", "")
DEFAULT_BROWSER = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
DEFAULT_VIDEOS = ("var/samples/camera-1.mp4", "var/samples/camera-2.mp4", "var/samples/camera-3.mp4")


class SettingsError(ValueError):
    pass


def read_env_file(path: Path) -> dict[str, str]:
    """KEY=VALUE lines; `#` comments, optional `export ` and surrounding quotes. No interpolation."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not key.isidentifier():
            raise SettingsError(f"{path.name}:{number}: expected KEY=VALUE")
        value = value.strip()
        if value[:1] in ("'", '"'):
            end = value.find(value[0], 1)
            if end == -1:
                raise SettingsError(f"{path.name}:{number}: unterminated quote")
            value = value[1:end]
        else:
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


@dataclass(frozen=True)
class Settings:
    demo_mode: bool = False
    demo_autofill: bool = False  # effective only in demo mode; load() defaults it on with DEMO_MODE
    demo_auto_login: bool = False
    demo_auto_approve: bool = False
    camera_limits: tuple[int, int] = (HARD_MIN, HARD_MAX)
    manager_limits: tuple[int, int] = (HARD_MIN, HARD_MAX)
    default_cameras: int = 2
    default_managers: int = 2
    dashboard_host: str = "localhost"
    security_port: int = 3000
    nvr_port: int = 3100
    camera_port_base: int = 3200
    manager_port_base: int = 3300
    demo_videos: tuple[str, ...] = DEFAULT_VIDEOS
    demo_video_loop: bool = True
    window_layout: str = "auto"
    browser_path: str = DEFAULT_BROWSER
    browser_headless: bool = False
    disconnect_grace_s: float = 3.0
    ticket_ttl_s: float = 60.0

    @classmethod
    def load(cls, environ: Mapping[str, str] | None = None, env_file: Path | None = ENV_FILE) -> "Settings":
        file_values = read_env_file(env_file) if env_file is not None else {}
        env = os.environ if environ is None else environ

        def raw(name: str) -> str | None:
            value = env.get(name)
            return file_values.get(name) if value is None else value

        def flag(name: str, default: bool) -> bool:
            value = raw(name)
            if value is None:
                return default
            lowered = value.strip().lower()
            if lowered in TRUE:
                return True
            if lowered in FALSE:
                return False
            raise SettingsError(f"{name} must be true or false")

        def number(name: str, default: int, low: int, high: int) -> int:
            value = raw(name)
            if value is None or value.strip() == "":
                return default
            try:
                parsed = int(value)
            except ValueError as exc:
                raise SettingsError(f"{name} must be an integer") from exc
            if not low <= parsed <= high:
                raise SettingsError(f"{name} must be between {low} and {high}")
            return parsed

        demo = flag("DEMO_MODE", False)
        limits = {}
        for kind, prefix in (("camera", "CAMERA"), ("manager", "MANAGER")):
            low = number(f"{prefix}_COUNT_MIN", HARD_MIN, HARD_MIN, HARD_MAX)
            high = number(f"{prefix}_COUNT_MAX", HARD_MAX, HARD_MIN, HARD_MAX)
            if low > high:
                raise SettingsError(f"{prefix}_COUNT_MIN must not exceed {prefix}_COUNT_MAX")
            limits[kind] = (low, high)
        layout = (raw("DEMO_WINDOW_LAYOUT") or "auto").strip().lower()
        if layout not in LAYOUTS:
            raise SettingsError(f"DEMO_WINDOW_LAYOUT must be one of {', '.join(LAYOUTS)}")
        videos = tuple(item.strip() for item in (raw("DEMO_VIDEO_SOURCES") or "").split(",") if item.strip())
        host = (raw("DASHBOARD_HOST") or "localhost").strip()
        if host not in ("localhost", "127.0.0.1"):
            raise SettingsError("DASHBOARD_HOST must be localhost or 127.0.0.1 (dashboards are local only)")
        try:
            grace = float(raw("DEMO_DISCONNECT_GRACE_S") or 3.0)
        except ValueError as exc:
            raise SettingsError("DEMO_DISCONNECT_GRACE_S must be a number") from exc
        if not 0.5 <= grace <= 60:
            raise SettingsError("DEMO_DISCONNECT_GRACE_S must be between 0.5 and 60")
        settings = cls(
            demo_mode=demo,
            demo_autofill=demo and flag("DEMO_AUTOFILL", True),
            demo_auto_login=demo and flag("DEMO_AUTO_LOGIN", True),
            demo_auto_approve=demo and flag("DEMO_AUTO_APPROVE", True),
            camera_limits=limits["camera"],
            manager_limits=limits["manager"],
            default_cameras=number("DEFAULT_CAMERA_COUNT", 2, HARD_MIN, HARD_MAX),
            default_managers=number("DEFAULT_MANAGER_COUNT", 2, HARD_MIN, HARD_MAX),
            dashboard_host=host,
            security_port=number("SECURITY_DASHBOARD_PORT", 3000, 1024, 65535),
            nvr_port=number("NVR_DASHBOARD_PORT", 3100, 1024, 65535),
            camera_port_base=number("CAMERA_DASHBOARD_PORT_BASE", 3200, 1024, 65535 - HARD_MAX),
            manager_port_base=number("MANAGER_DASHBOARD_PORT_BASE", 3300, 1024, 65535 - HARD_MAX),
            demo_videos=videos or DEFAULT_VIDEOS,
            demo_video_loop=flag("DEMO_VIDEO_LOOP", True),
            window_layout=layout,
            browser_path=(raw("DEMO_BROWSER") or DEFAULT_BROWSER).strip(),
            browser_headless=flag("DEMO_BROWSER_HEADLESS", False),
            disconnect_grace_s=grace,
        )
        for kind in KINDS:
            low, high = settings.limits(kind)
            if not low <= settings.default_count(kind) <= high:
                raise SettingsError(f"default {kind} count must be within {low}..{high}")
        settings.check_ports(())
        return settings

    # ------------------------------------------------------------------ queries
    def limits(self, kind: str) -> tuple[int, int]:
        return self.camera_limits if kind == "camera" else self.manager_limits

    def default_count(self, kind: str) -> int:
        return self.default_cameras if kind == "camera" else self.default_managers

    def port_for(self, kind: str, index: int = 0) -> int:
        if kind == "security":
            return self.security_port
        if kind == "nvr":
            return self.nvr_port
        if not 1 <= index <= self.limits(kind)[1]:
            raise ValueError(f"{kind} index {index} is outside the configured limit")
        return (self.camera_port_base if kind == "camera" else self.manager_port_base) + index

    def index_for_port(self, kind: str, port: int) -> int | None:
        base = self.camera_port_base if kind == "camera" else self.manager_port_base
        index = port - base
        return index if 1 <= index <= self.limits(kind)[1] else None

    def dashboard_ports(self) -> list[int]:
        ports = [self.security_port, self.nvr_port]
        for kind in KINDS:
            ports += [self.port_for(kind, i) for i in range(1, self.limits(kind)[1] + 1)]
        return ports

    def check_ports(self, reserved) -> None:
        """Dashboard ports must not collide with each other or with the service ports."""
        ports = self.dashboard_ports()
        duplicates = sorted({p for p in ports if ports.count(p) > 1})
        if duplicates:
            raise SettingsError(f"dashboard ports overlap: {duplicates}")
        clash = sorted(set(ports) & set(reserved))
        if clash:
            raise SettingsError(f"dashboard ports collide with service ports: {clash}")

    def video_for(self, index: int) -> Path:
        """Default demo video of camera `index` (1-based); the list repeats when there are more cameras."""
        item = Path(self.demo_videos[(index - 1) % len(self.demo_videos)])
        return item if item.is_absolute() else ROOT / item

    def public(self) -> dict:
        """Non-secret values for the NVR dashboard."""
        return {
            "demoMode": self.demo_mode, "autofill": self.demo_autofill, "autoLogin": self.demo_auto_login,
            "autoApprove": self.demo_auto_approve,
            "limits": {kind: {"min": self.limits(kind)[0], "max": self.limits(kind)[1]} for kind in KINDS},
            "defaults": {"cameraCount": self.default_cameras, "managerCount": self.default_managers},
            "ports": {"security": self.security_port, "nvr": self.nvr_port, "cameraBase": self.camera_port_base,
                      "managerBase": self.manager_port_base},
            "host": self.dashboard_host, "windowLayout": self.window_layout, "layouts": list(LAYOUTS),
            "videoLoop": self.demo_video_loop, "disconnectGraceSec": self.disconnect_grace_s,
            "browserHeadless": self.browser_headless,
        }
