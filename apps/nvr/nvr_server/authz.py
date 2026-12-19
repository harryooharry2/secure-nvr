"""Authorization snapshot from Security (`GET /v1/internal/grants`) plus in-order event updates.

Every mTLS peer is checked against it: role, principal id, an *active* certificate serial,
and for cameras the NVR assignment, for Managers an ACTIVE grant. The lease bounds how long
the NVR keeps publishing without hearing from Security.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from nvrproto import ids
from nvrproto.pki import CertIdentity


class SyncFormatError(ValueError):
    pass


@dataclass
class Snapshot:
    version: int
    cameras: set[str]
    principals: dict[str, tuple[str, set[str]]]
    grants: dict[str, tuple[str, int]]


@dataclass
class Authorization:
    nvr_id: str
    security_id: str
    monotonic: Callable[[], float] = time.monotonic
    snapshot: Snapshot | None = None
    lease_until: float = 0.0
    last_sync: float | None = None
    listeners: list = field(default_factory=list)

    # ------------------------------------------------------------------ sync
    def install(self, sync: dict) -> Snapshot:
        try:
            if sync["nvrId"] != self.nvr_id:
                raise SyncFormatError("snapshot for another NVR")
            version = int(sync["version"])
            cameras = {c for c in sync["cameras"] if ids.is_uuid(c)}
            principals = {pid: (str(p["role"]), set(p["activeSerials"])) for pid, p in sync["principals"].items()
                          if ids.is_uuid(pid)}
            grants = {g["managerId"]: (str(g["status"]), int(g["grantVersion"])) for g in sync["grants"]}
            lease_s = float(sync["leaseSeconds"])
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise SyncFormatError(f"malformed grants snapshot: {exc}") from exc
        previous = self.snapshot
        self.snapshot = Snapshot(version, cameras, principals, grants)
        now = self.monotonic()
        self.last_sync = now
        self.lease_until = now + lease_s
        self._notify(previous)
        return self.snapshot

    def lease_valid(self) -> bool:
        return self.snapshot is not None and self.monotonic() < self.lease_until

    def lease_remaining_ms(self) -> int:
        return max(0, int((self.lease_until - self.monotonic()) * 1000)) if self.snapshot else 0

    @property
    def version(self) -> int:
        return self.snapshot.version if self.snapshot else 0

    # ------------------------------------------------------------------ peer checks
    def _active(self, identity: CertIdentity | None, role: str) -> bool:
        if identity is None or identity.role != role or self.snapshot is None:
            return False
        entry = self.snapshot.principals.get(identity.principal_id)
        return entry is not None and entry[0] == role and identity.serial in entry[1]

    def camera_allowed(self, identity: CertIdentity | None) -> bool:
        return self._active(identity, "camera") and identity.principal_id in self.snapshot.cameras

    def manager_allowed(self, identity: CertIdentity | None) -> bool:
        if not self._active(identity, "manager"):
            return False
        grant = self.snapshot.grants.get(identity.principal_id)
        return grant is not None and grant[0] == "ACTIVE"

    def security_allowed(self, identity: CertIdentity | None) -> bool:
        return identity is not None and identity.principal_id == self.security_id and \
            self._active(identity, "security")

    def grant_version(self, manager_id: str) -> int | None:
        if self.snapshot is None:
            return None
        grant = self.snapshot.grants.get(manager_id)
        return grant[1] if grant and grant[0] == "ACTIVE" else None

    def active_managers(self) -> set[str]:
        if self.snapshot is None:
            return set()
        return {m for m, (status, _) in self.snapshot.grants.items() if status == "ACTIVE"}

    # ------------------------------------------------------------------ events
    def apply_event(self, version: int, kind: str, payload: dict) -> None:
        """Applies one event whose version is exactly the next one."""
        assert self.snapshot is not None and version == self.snapshot.version + 1
        previous = Snapshot(self.snapshot.version, set(self.snapshot.cameras),
                            {k: (r, set(s)) for k, (r, s) in self.snapshot.principals.items()},
                            dict(self.snapshot.grants))
        snap = self.snapshot
        if kind == "ASSIGNMENT":
            camera_id = payload["cameraId"]
            if payload["status"] == "ASSIGNED":
                snap.cameras.add(camera_id)
            else:
                snap.cameras.discard(camera_id)
        elif kind == "CERT_REVOKED":
            entry = snap.principals.get(payload["principalId"])
            if entry is not None:
                entry[1].discard(payload["serial"])
        elif kind == "GRANT":
            snap.grants[payload["managerId"]] = (payload["status"], version)
        else:
            raise SyncFormatError(f"unknown event kind {kind}")
        snap.version = version
        self._notify(previous)

    def _notify(self, previous: Snapshot | None) -> None:
        for listener in self.listeners:
            listener(previous, self.snapshot)
