"""Filesystem layout and non-secret system configuration."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path


def project_root() -> Path:
    env = os.environ.get("SECURENVR_HOME")
    if env:
        return Path(env).resolve()
    return Path(__file__).resolve().parents[3]


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise RuntimeError(f"{path} is not a real directory")
    if info.st_uid != os.getuid():
        raise RuntimeError(f"{path} is not owned by the current user")
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)


@dataclass(frozen=True)
class Paths:
    root: Path

    @classmethod
    def default(cls) -> "Paths":
        return cls(project_root())

    @property
    def var(self) -> Path:
        return self.root / "var"

    @property
    def db_dir(self) -> Path:
        return self.var / "db"

    @property
    def run_dir(self) -> Path:
        return self.var / "run"

    @property
    def log_dir(self) -> Path:
        return self.var / "log"

    @property
    def pki_dir(self) -> Path:
        return self.var / "pki"

    @property
    def assets_dir(self) -> Path:
        return self.var / "assets"

    @property
    def agents_dir(self) -> Path:
        return self.var / "agents"

    @property
    def secrets_dir(self) -> Path:
        return self.var / "secrets"

    @property
    def tmp_dir(self) -> Path:
        return self.var / "tmp"

    @property
    def config_file(self) -> Path:
        return self.root / "config" / "system.json"

    @property
    def ca_cert(self) -> Path:
        return self.pki_dir / "ca.pem"

    @property
    def keychain_index(self) -> Path:
        return self.var / "keychain-index.json"

    @property
    def web_dist(self) -> Path:
        return self.root / "apps" / "web" / "ui" / "dist"

    @property
    def socket_dir(self) -> Path:
        # macOS limits sun_path to 104 bytes, so sockets live in a short private directory.
        digest = hashlib.sha256(str(self.root).encode()).hexdigest()[:8]
        return Path(f"/tmp/securenvr-{os.getuid()}-{digest}")

    def socket(self, name: str) -> Path:
        return self.socket_dir / f"{name}.sock"

    def agent_dir(self, role: str, principal_id: str) -> Path:
        return self.agents_dir / f"{role}-{principal_id}"

    def ensure(self) -> None:
        for path in (self.var, self.db_dir, self.run_dir, self.log_dir, self.pki_dir, self.assets_dir,
                     self.agents_dir, self.secrets_dir, self.tmp_dir, self.socket_dir):
            _ensure_private_dir(path)
        self.config_file.parent.mkdir(parents=True, exist_ok=True)


def camera_socket_name(camera_id: str) -> str:
    return "cam-" + camera_id.replace("-", "")


def manager_socket_name(manager_id: str) -> str:
    return "mgr-" + manager_id.replace("-", "")


@dataclass(frozen=True)
class SystemConfig:
    nvr_id: str
    security_id: str
    namespace: str
    ca_fingerprint: str
    host: str = "127.0.0.1"
    ui_port: int = 8443
    enroll_port: int = 9443
    security_mtls_port: int = 9444
    nvr_mtls_port: int = 9543
    delta_ns: int = 50_000_000
    disclosure_delay: int = 2
    chain_length: int = 72_000
    lease_seconds: int = 15
    lease_renew_seconds: int = 5
    keychain_service: str = "com.securenvr"
    extra: dict = field(default_factory=dict)

    @classmethod
    def load(cls, paths: Paths) -> "SystemConfig":
        data = json.loads(paths.config_file.read_text())
        return cls(**data)

    def save(self, paths: Paths) -> None:
        paths.config_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = paths.config_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(paths.config_file)

    @property
    def ui_origins(self) -> tuple[str, ...]:
        return (f"https://127.0.0.1:{self.ui_port}", f"https://localhost:{self.ui_port}")

    def security_enroll_url(self) -> str:
        return f"https://{self.host}:{self.enroll_port}"

    def security_mtls_url(self) -> str:
        return f"https://{self.host}:{self.security_mtls_port}"

    def nvr_mtls_url(self) -> str:
        return f"https://{self.host}:{self.nvr_mtls_port}"
