"""Demo access (v1.1, DEMO_MODE only): local demo accounts, autofill credentials, login tickets.

Demo accounts are ordinary accounts (scrypt hash, roles, sessions, RBAC) for the current
topology: security_admin, nvr_admin, camera_NN and manager_NN. camera_NN may only operate
Camera NN; manager_NN is bound to Manager NN like any viewer account. Passwords are random
per installation and kept in var/secrets/demo-credentials.json (0600, git-ignored); they are
never logged, never placed in a URL and never read from the environment. With demo mode off
every demo account is disabled and its sessions are revoked.

Login tickets open a launched dashboard already authenticated: 32 random bytes delivered in
the URL fragment (browsers never send fragments to a server), single use, bound to one
dashboard, short-lived, kept only as a SHA-256 hash. A ticket is issued only to an
authenticated nvr_operator session (or the local operator command) for a known dashboard.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import time
from pathlib import Path

from .auth import CAMERA_OPERATOR, NVR_OPERATOR, SECURITY_APPROVER, VIEWER, AccountStore, generate_password
from .instances import Dashboard, DashboardRegistry

log = logging.getLogger("supervisor.demo")

SECURITY_ACCOUNT, NVR_ACCOUNT = "security_admin", "nvr_admin"
CREDENTIALS_FILE = "demo-credentials.json"


def account_for(dashboard: Dashboard) -> str:
    if dashboard.kind == "security":
        return SECURITY_ACCOUNT
    if dashboard.kind == "nvr":
        return NVR_ACCOUNT
    return f"{dashboard.kind}_{dashboard.index:02d}"


def binding_for(dashboard: Dashboard) -> tuple[tuple[str, ...], str | None, str | None]:
    """(roles, manager_id, scope) of a dashboard's demo account."""
    if dashboard.kind == "security":
        return (SECURITY_APPROVER,), None, None
    if dashboard.kind == "nvr":
        return (NVR_OPERATOR,), None, None
    if dashboard.kind == "camera":
        return (CAMERA_OPERATOR,), None, dashboard.key
    return (VIEWER,), dashboard.instance_id, dashboard.key


class DemoCredentials:
    """{username: password} in a 0600 file under var/secrets; written atomically."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, str]:
        try:
            data = json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}
        except ValueError:
            log.warning("%s is unreadable; demo passwords will be regenerated", self.path.name)
            return {}
        if not isinstance(data, dict):
            return {}
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}

    def save(self, values: dict[str, str]) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = self.path.with_name(f".{self.path.name}.{secrets.token_hex(4)}")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(values, handle, indent=1, sort_keys=True)
        os.replace(temp, self.path)
        os.chmod(self.path, 0o600)


class DemoAccounts:
    def __init__(self, accounts: AccountStore, credentials: DemoCredentials, registry: DashboardRegistry) -> None:
        self.accounts = accounts
        self.credentials = credentials
        self.registry = registry

    def sync(self, enabled: bool) -> dict:
        """Creates/updates the demo accounts of the current topology; disables the rest (and all when off).

        Runs in a worker thread (password hashing); `revoke` lists the users whose sessions the
        caller must revoke on the event loop.
        """
        summary = {"created": [], "updated": [], "disabled": [], "skipped": [], "revoke": []}
        if not enabled:
            for account in self.accounts.demo_accounts():
                if not account.disabled:
                    self.accounts.disable(account.username)
                    summary["disabled"].append(account.username)
            summary["revoke"] = [a.username for a in self.accounts.demo_accounts()]
            return summary
        stored = self.credentials.load()
        changed = False
        desired = {account_for(d): binding_for(d) for d in self.registry.current()}
        for username, (roles, manager_id, scope) in desired.items():
            account = self.accounts.get(username)
            if account is not None and not account.demo:
                # A permanent account with this name exists: never modified by the demo.
                summary["skipped"].append(username)
                continue
            password = stored.get(username)
            if account is None:
                if password is None:
                    password = stored[username] = generate_password()
                    changed = True
                self.accounts.create(username, roles, password, manager_id, scope, demo=True)
                summary["created"].append(username)
                continue
            if password is None:
                password = stored[username] = generate_password()
                changed = True
                self.accounts.set_password(username, password)
            if (frozenset(roles), manager_id, scope) != (account.roles, account.manager_id, account.scope):
                self.accounts.update_binding(username, roles, manager_id, scope)
                summary["revoke"].append(username)
                summary["updated"].append(username)
            if account.disabled:
                self.accounts.enable(username)
                summary["updated"].append(username)
        for account in self.accounts.demo_accounts():
            if account.username not in desired and not account.disabled:
                self.accounts.disable(account.username)
                summary["revoke"].append(account.username)
                summary["disabled"].append(account.username)
        if changed:
            self.credentials.save(stored)
        if any(summary[k] for k in ("created", "updated", "disabled")):
            log.info("demo accounts: created %s, updated %s, disabled %s", summary["created"], summary["updated"],
                     summary["disabled"])
        return summary

    def credentials_for(self, dashboard: Dashboard) -> tuple[str, str] | None:
        username = account_for(dashboard)
        account = self.accounts.get(username)
        if account is None or account.disabled or not account.demo:
            return None
        password = self.credentials.load().get(username)
        return (username, password) if password else None

    def username_for(self, dashboard: Dashboard) -> str | None:
        username = account_for(dashboard)
        account = self.accounts.get(username)
        return username if account is not None and account.demo and not account.disabled else None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class LoginTickets:
    def __init__(self, ttl_s: float = 60.0) -> None:
        self.ttl_s = ttl_s
        self._tickets: dict[str, tuple[str, str, float]] = {}

    def issue(self, dashboard: str, username: str) -> str:
        self._purge()
        token = secrets.token_urlsafe(32)
        self._tickets[_hash(token)] = (dashboard, username, time.monotonic() + self.ttl_s)
        return token

    def redeem(self, token: str, dashboard: str) -> str | None:
        """Username for a valid ticket of this dashboard; the ticket is consumed either way."""
        if not isinstance(token, str) or not 20 <= len(token) <= 100:
            return None
        entry = self._tickets.pop(_hash(token), None)
        if entry is None:
            return None
        bound, username, expires = entry
        if bound != dashboard or time.monotonic() > expires:
            return None
        return username

    def clear(self) -> int:
        count = len(self._tickets)
        self._tickets.clear()
        return count

    def _purge(self) -> None:
        now = time.monotonic()
        for key in [k for k, (_, _, expires) in self._tickets.items() if expires < now]:
            del self._tickets[key]
