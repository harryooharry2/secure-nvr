"""Accounts (scrypt), roles, per-dashboard session slots and CSRF tokens.

Each dashboard has its own cookie slot (`__Host-nvr-<slot>`) so the four screens can be
opened side by side; a slot only accepts an account holding that slot's role.
Session tokens are kept only as SHA-256 hashes in memory.

v1.1 instance dashboards (Camera 01, Manager 02, ...) each get their own cookie name
(`__Host-nvr-i-<key>`) and their sessions are bound to that dashboard. Cookies for localhost
are shared across ports, so isolation never relies on the port alone: a session found under
another dashboard's cookie, or presented on another port, is rejected.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from nvrproto.db import Database

from .util import utc_now

LAB_OPERATOR = "lab_operator"
SECURITY_APPROVER = "security_approver"
NVR_OPERATOR = "nvr_operator"
CAMERA_OPERATOR = "camera_operator"
VIEWER = "viewer"
ROLES = (LAB_OPERATOR, SECURITY_APPROVER, NVR_OPERATOR, CAMERA_OPERATOR, VIEWER)

SLOT_ROLE = {
    "lab": LAB_OPERATOR,
    "security": SECURITY_APPROVER,
    "nvr": NVR_OPERATOR,
    "camera": CAMERA_OPERATOR,
    "viewer": VIEWER,
}
INITIAL_ACCOUNTS = (
    ("lab", LAB_OPERATOR),
    ("secadmin", SECURITY_APPROVER),
    ("nvrop", NVR_OPERATOR),
    ("camop", CAMERA_OPERATOR),
    ("camop2", CAMERA_OPERATOR),
)

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1
SCRYPT_MAXMEM = 64 * 1024 * 1024
SESSION_IDLE_S = 30 * 60
SESSION_ABSOLUTE_S = 12 * 3600
MAX_FAILURES = 5
LOCKOUT_S = 30


def cookie_name(slot: str, dashboard: str | None = None) -> str:
    return f"__Host-nvr-i-{dashboard}" if dashboard else f"__Host-nvr-{slot}"


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P,
                            maxmem=SCRYPT_MAXMEM, dklen=32)
    encode = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${encode(salt)}${encode(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                                maxmem=SCRYPT_MAXMEM, dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def generate_password() -> str:
    return secrets.token_urlsafe(15)


@dataclass(frozen=True)
class Account:
    username: str
    roles: frozenset[str]
    manager_id: str | None
    disabled: bool
    scope: str | None = None
    demo: bool = False


class AccountStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, username: str, roles: tuple[str, ...], password: str, manager_id: str | None = None,
               scope: str | None = None, demo: bool = False) -> None:
        if any(role not in ROLES for role in roles):
            raise ValueError("unknown role")
        self.db.execute(
            "INSERT INTO accounts (username, password_hash, roles, manager_id, disabled, created_at, scope, demo) "
            "VALUES (?, ?, ?, ?, 0, ?, ?, ?)",
            (username, hash_password(password), ",".join(roles), manager_id, utc_now(), scope, int(demo)))

    def update_binding(self, username: str, roles: tuple[str, ...], manager_id: str | None,
                       scope: str | None) -> None:
        if any(role not in ROLES for role in roles):
            raise ValueError("unknown role")
        self.db.execute("UPDATE accounts SET roles = ?, manager_id = ?, scope = ? WHERE username = ?",
                        (",".join(roles), manager_id, scope, username))

    def enable(self, username: str) -> None:
        self.db.execute("UPDATE accounts SET disabled = 0 WHERE username = ?", (username,))

    def demo_accounts(self) -> list[Account]:
        rows = self.db.query("SELECT username FROM accounts WHERE demo = 1 ORDER BY username")
        return [account for account in (self.get(row["username"]) for row in rows) if account is not None]

    def set_password(self, username: str, password: str) -> None:
        self.db.execute("UPDATE accounts SET password_hash = ?, disabled = 0 WHERE username = ?",
                        (hash_password(password), username))

    def get(self, username: str) -> Account | None:
        row = self.db.one("SELECT username, roles, manager_id, disabled, scope, demo FROM accounts "
                          "WHERE username = ?", (username,))
        if row is None:
            return None
        return Account(row["username"], frozenset(filter(None, row["roles"].split(","))), row["manager_id"],
                       bool(row["disabled"]), row["scope"], bool(row["demo"]))

    def authenticate(self, username: str, password: str) -> Account | None:
        row = self.db.one("SELECT password_hash FROM accounts WHERE username = ?", (username,))
        # Hash even for unknown users so response time does not reveal which names exist.
        stored = row["password_hash"] if row else hash_password(secrets.token_hex(8))
        if not verify_password(password, stored) or row is None:
            return None
        account = self.get(username)
        return account if account is not None and not account.disabled else None

    def disable(self, username: str) -> None:
        self.db.execute("UPDATE accounts SET disabled = 1 WHERE username = ?", (username,))

    def viewer_for_manager(self, manager_id: str) -> Account | None:
        row = self.db.one("SELECT username FROM accounts WHERE manager_id = ? AND demo = 0", (manager_id,))
        return self.get(row["username"]) if row else None

    def ensure_initial(self, credentials_file: Path) -> list[tuple[str, str]]:
        """Creates missing initial accounts; new passwords are appended to the 0600 credentials file."""
        created = []
        for username, role in INITIAL_ACCOUNTS:
            if self.get(username) is None:
                password = generate_password()
                self.create(username, (role,), password)
                created.append((username, password))
        if created:
            append_credentials(credentials_file, created)
        return created


def append_credentials(path: Path, entries: list[tuple[str, str]]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as handle:
        for username, password in entries:
            handle.write(f"{utc_now()}\t{username}\t{password}\n")
    os.chmod(path, 0o600)


@dataclass
class Session:
    slot: str
    username: str
    roles: frozenset[str]
    manager_id: str | None
    csrf_token: str
    token_hash: str
    dashboard: str | None = None
    scope: str | None = None
    demo: bool = False
    created: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)

    def public(self) -> dict:
        return {"authenticated": True, "username": self.username, "roles": sorted(self.roles),
                "csrfToken": self.csrf_token, "managerId": self.manager_id, "dashboard": self.dashboard,
                "scope": self.scope}


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._failures: dict[str, tuple[int, float]] = {}

    def create(self, slot: str, account: Account, dashboard: str | None = None) -> tuple[str, Session]:
        if SLOT_ROLE[slot] not in account.roles:
            raise PermissionError("account lacks the role for this dashboard")
        token = secrets.token_urlsafe(32)
        session = Session(slot, account.username, account.roles, account.manager_id, secrets.token_urlsafe(32),
                          _token_hash(token), dashboard, account.scope, account.demo)
        self._sessions[session.token_hash] = session
        return token, session

    def get(self, slot: str, token: str | None, dashboard: str | None = None) -> Session | None:
        if not token:
            return None
        session = self._sessions.get(_token_hash(token))
        if session is None or session.slot != slot or session.dashboard != dashboard:
            return None
        now = time.monotonic()
        if now - session.last_seen > SESSION_IDLE_S or now - session.created > SESSION_ABSOLUTE_S:
            self._sessions.pop(session.token_hash, None)
            return None
        session.last_seen = now
        return session

    def delete(self, token: str | None) -> None:
        if token:
            self._sessions.pop(_token_hash(token), None)

    def revoke_user(self, username: str) -> int:
        return self.revoke_where(lambda session: session.username == username)

    def revoke_dashboard(self, dashboard: str) -> int:
        return self.revoke_where(lambda session: session.dashboard == dashboard)

    def revoke_where(self, predicate) -> int:
        doomed = [key for key, session in self._sessions.items() if predicate(session)]
        for key in doomed:
            del self._sessions[key]
        return len(doomed)

    def active(self) -> list[Session]:
        now = time.monotonic()
        return [s for s in self._sessions.values()
                if now - s.last_seen <= SESSION_IDLE_S and now - s.created <= SESSION_ABSOLUTE_S]

    def check_csrf(self, session: Session, header: str | None) -> bool:
        return header is not None and hmac.compare_digest(header.encode(), session.csrf_token.encode())

    # login throttling -------------------------------------------------------------
    def locked_for(self, username: str) -> float:
        count, since = self._failures.get(username, (0, 0.0))
        if count < MAX_FAILURES:
            return 0.0
        return max(0.0, LOCKOUT_S - (time.monotonic() - since))

    def record_failure(self, username: str) -> None:
        count, _ = self._failures.get(username, (0, 0.0))
        self._failures[username] = (count + 1, time.monotonic())

    def record_success(self, username: str) -> None:
        self._failures.pop(username, None)
