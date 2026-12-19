"""P1 enrollment: shared encodings and the agent-side client (NVR, Camera, Manager).

Flow: request (poll-secret hash) -> approver decision -> one-time token picked up by polling
-> X25519 ephemeral key -> HPKE-sealed Ed25519 key + certificate -> proof of possession.
The private key and poll secret live only in the Keychain; files hold public data.

A newly issued key is first stored under a staging name, then promoted once Security accepts
the proof. If the answer to the proof is lost, `recover()` asks Security (over mTLS with the
staged identity) whether the certificate became active, so no key is lost or overwritten.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import datetime as dt
import hashlib
import json
import os
import secrets
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

import aiohttp
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from . import cryptostats, hpke, pki
from .cbor import enc
from .config import Paths, SystemConfig
from .keystore import KeyStore
from .tlsclient import PeerIdentityError, TlsClient

ENROLL_INFO = "NVR/enroll/v2"
PROOF_DOMAIN = "NVR/enroll/proof/v2"
POLLING_STATES = ("PENDING_REVIEW", "APPROVED")
STATE_FILE = "enrollment.json"
CERT_FILE = "cert.pem"
STAGED_CERT_FILE = "cert.staged.pem"
UNREACHABLE = "SECURITY_UNREACHABLE"

Call = Callable[..., Awaitable[tuple[int, Any]]]


def enroll_info(request_id: str) -> bytes:
    return enc([ENROLL_INFO, request_id])


def enroll_aad(principal_id: str, role: str, fingerprint: str) -> bytes:
    return enc([principal_id, role, fingerprint])


def proof_message(request_id: str, principal_id: str, role: str, fingerprint: str, challenge: bytes) -> bytes:
    return enc([PROOF_DOMAIN, request_id, principal_id, role, bytes.fromhex(fingerprint), challenge])


class EnrollmentError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Identity:
    role: str
    principal_id: str
    cert_pem: bytes
    private_key: ed25519.Ed25519PrivateKey
    serial: str
    fingerprint: str
    not_after: dt.datetime

    def __repr__(self) -> str:
        return f"Identity({self.role}:{self.principal_id}, serial={self.serial})"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(value: Any, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise EnrollmentError("BAD_RESPONSE", f"{field} is not base64") from exc


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _write_public(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def _error_code(reply: Any, status: int) -> str:
    return reply.get("code", f"HTTP_{status}") if isinstance(reply, dict) else f"HTTP_{status}"


class EnrollmentClient:
    def __init__(self, paths: Paths, config: SystemConfig, keystore: KeyStore, role: str, principal_id: str) -> None:
        self.paths = paths
        self.config = config
        self.keystore = keystore
        self.role = role
        self.principal_id = principal_id
        self.ca_pem = paths.ca_cert.read_bytes()
        self.ca_cert = pki.check_ca_pin(self.ca_pem, config.ca_fingerprint)
        self.dir = paths.agent_dir(role, principal_id)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.key_name = f"{role}:{principal_id}"
        self.staged_name = f"{self.key_name}#staged"
        self.poll_name = f"poll:{role}:{principal_id}"
        self.security = TlsClient(self.ca_pem, "security", config.security_id, tmp_dir=paths.tmp_dir)
        self.base_url = config.security_enroll_url()

    # ------------------------------------------------------------------ local state
    @property
    def state_path(self) -> Path:
        return self.dir / STATE_FILE

    @property
    def cert_path(self) -> Path:
        return self.dir / CERT_FILE

    @property
    def staged_cert_path(self) -> Path:
        return self.dir / STAGED_CERT_FILE

    def state(self) -> dict:
        if not self.state_path.exists():
            return {"status": "UNREGISTERED"}
        return json.loads(self.state_path.read_text())

    def _save(self, **fields) -> dict:
        state = {**self.state(), **fields, "updatedAt": _utc_now()}
        tmp = self.state_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(state, handle)
        tmp.replace(self.state_path)
        return state

    def public_state(self) -> dict:
        """Dashboard view: status and certificate metadata only."""
        state = self.state()
        return {key: state.get(key) for key in ("status", "requestId", "reason", "serial", "fingerprint",
                                                 "expiresAt", "updatedAt")}

    def _load_pair(self, cert_path: Path, key_name: str) -> Identity | None:
        if not cert_path.exists():
            return None
        key_der = self.keystore.get(key_name)
        if key_der is None:
            return None
        cert = pki.load_cert(cert_path.read_bytes())
        key = pki.load_private_key_der(key_der)
        try:
            pki.verify_issued_by(cert, self.ca_cert)
            identity = pki.cert_identity(cert)
        except Exception:
            return None
        if not pki.keys_match(key, cert) or identity.role != self.role or \
                identity.principal_id != self.principal_id or identity.not_after <= pki.utcnow():
            return None
        return Identity(self.role, self.principal_id, pki.cert_pem(cert), key, identity.serial,
                        identity.fingerprint, identity.not_after)

    def identity(self) -> Identity | None:
        """The current certificate and key, if both are present, match, and are still valid."""
        if self.state().get("status") != "ACTIVE":
            return None
        return self._load_pair(self.cert_path, self.key_name)

    def mtls_client(self, expected_role: str, expected_id: str | None, identity: Identity | None = None) -> TlsClient:
        identity = identity or self.identity()
        if identity is None:
            raise EnrollmentError("NOT_ENROLLED", "no active certificate")
        return TlsClient(self.ca_pem, expected_role, expected_id, identity.cert_pem, identity.private_key,
                         self.paths.tmp_dir)

    # ------------------------------------------------------------------ staging
    def _stage(self, cert, key_der: bytes, request_id: str) -> None:
        self.keystore.put(self.staged_name, key_der)
        _write_public(self.staged_cert_path, pki.cert_pem(cert))
        self._save(staged={"requestId": request_id, "serial": pki.serial_hex(cert)})

    def _promote(self) -> None:
        key_der = self.keystore.get(self.staged_name)
        cert = pki.load_cert(self.staged_cert_path.read_bytes())
        identity = pki.cert_identity(cert)
        self.keystore.put(self.key_name, key_der)
        self.staged_cert_path.replace(self.cert_path)
        self.keystore.delete(self.staged_name)
        self._save(status="ACTIVE", requestId=(self.state().get("staged") or {}).get("requestId"), reason=None,
                   serial=identity.serial, fingerprint=identity.fingerprint,
                   expiresAt=identity.not_after.isoformat(), staged=None)

    def _discard_staged(self) -> None:
        self.keystore.delete(self.staged_name)
        self.staged_cert_path.unlink(missing_ok=True)
        self._save(staged=None)

    async def recover(self) -> None:
        """Resolves a staged key left by an interrupted proof (see module docstring)."""
        if not self.state().get("staged"):
            return
        staged = self._load_pair(self.staged_cert_path, self.staged_name)
        if staged is None:
            self._discard_staged()
            return
        client = self.mtls_client("security", self.config.security_id, staged)
        try:
            status, reply = await client.request("GET", self.config.security_mtls_url() + "/v1/principals/self")
        except (PeerIdentityError, aiohttp.ClientError, OSError, TimeoutError) as exc:
            raise EnrollmentError(UNREACHABLE, "Security Server unreachable") from exc
        finally:
            await client.close()
        if status == 200 and isinstance(reply, dict) and reply.get("status") == "ACTIVE":
            self._promote()
            self.keystore.delete(self.poll_name)
        else:
            self._discard_staged()
            if self.state().get("status") != "ACTIVE":
                self._save(status="FAILED", reason=_error_code(reply, status))

    # ------------------------------------------------------------------ enrollment API calls
    async def _call(self, method: str, path: str, body: Any = None, headers: dict | None = None) -> tuple[int, Any]:
        try:
            return await self.security.request(method, self.base_url + path, body, headers)
        except PeerIdentityError as exc:
            raise EnrollmentError("SECURITY_IDENTITY", str(exc)) from exc
        except (aiohttp.ClientError, OSError, TimeoutError) as exc:
            raise EnrollmentError(UNREACHABLE, f"Security Server unreachable ({type(exc).__name__})") from exc

    async def request(self) -> dict:
        """Starts (or restarts after denial/failure) a registration request."""
        state = self.state()
        if state.get("status") in POLLING_STATES or (state.get("status") == "ACTIVE" and self.identity()):
            return self.public_state()
        request_id = str(uuid.uuid4())
        poll_secret = secrets.token_urlsafe(32)
        self.keystore.put(self.poll_name, poll_secret.encode())
        status, reply = await self._call("POST", "/v1/enrollment-requests", {
            "role": self.role, "principalId": self.principal_id, "requestId": request_id,
            "pollSecretHash": hashlib.sha256(poll_secret.encode()).hexdigest()})
        if status != 201:
            self.keystore.delete(self.poll_name)
            raise EnrollmentError(_error_code(reply, status),
                                  (reply or {}).get("message", "enrollment request rejected")
                                  if isinstance(reply, dict) else "enrollment request rejected")
        self._save(status=reply["status"], requestId=request_id, reason=None)
        return self.public_state()

    async def poll(self) -> dict:
        """Checks the request; when approved, picks up the token and completes enrollment."""
        await self.recover()
        state = self.state()
        if state.get("status") not in POLLING_STATES:
            return self.public_state()
        poll_secret = self.keystore.get(self.poll_name)
        if poll_secret is None:
            self._save(status="FAILED", reason="poll secret missing")
            return self.public_state()
        request_id = state["requestId"]
        status, reply = await self._call("GET", f"/v1/enrollment-requests/{request_id}",
                                         headers={"X-Poll-Secret": poll_secret.decode()})
        if status != 200:
            self._save(status="FAILED", reason=_error_code(reply, status))
            return self.public_state()
        if reply.get("token"):
            await self._complete(request_id, reply["token"])
        elif reply["status"] != state.get("status"):
            self._save(status=reply["status"], reason=reply.get("reason"))
        return self.public_state()

    async def _complete(self, request_id: str, token: str) -> None:
        ephemeral = x25519.X25519PrivateKey.generate()
        try:
            status, reply = await self._call("POST", "/v1/enrollments", {
                "token": token, "principalId": self.principal_id, "role": self.role, "requestId": request_id,
                "ephemeralPublicKey": _b64(ephemeral.public_key().public_bytes_raw())})
            if status != 200:
                raise EnrollmentError(_error_code(reply, status), "enrollment rejected")
            cert, key_der, challenge = self._open_issuance(reply, ephemeral, request_id)
        except EnrollmentError as exc:
            self._save(status="FAILED", reason=exc.code)
            return
        self._stage(cert, key_der, request_id)
        if await self._prove(self._call, f"/v1/enrollments/{request_id}/proof", cert, key_der, challenge,
                             request_id):
            self.keystore.delete(self.poll_name)

    def _open_issuance(self, reply: Any, ephemeral: x25519.X25519PrivateKey, request_id: str):
        """Verifies the issued certificate and opens the HPKE-sealed private key."""
        if not isinstance(reply, dict) or str(reply.get("caPem", "")).encode() != self.ca_pem:
            raise EnrollmentError("CA_MISMATCH", "issuer CA does not match the pinned CA")
        try:
            cert = pki.load_cert(reply["certificatePem"])
            pki.verify_issued_by(cert, self.ca_cert)
            identity = pki.cert_identity(cert)
        except Exception as exc:
            raise EnrollmentError("BAD_CERTIFICATE", "certificate is not issued by the pinned CA") from exc
        if (identity.role, identity.principal_id) != (self.role, self.principal_id) or \
                identity.fingerprint != reply.get("fingerprint") or identity.serial != reply.get("serial"):
            raise EnrollmentError("BAD_CERTIFICATE", "certificate identity does not match the request")
        try:
            key_der = hpke.open_sealed(ephemeral, _unb64(reply.get("sealedKey"), "sealedKey"),
                                       enroll_info(request_id),
                                       enroll_aad(self.principal_id, self.role, identity.fingerprint))
            key = pki.load_private_key_der(key_der)
        except Exception as exc:
            raise EnrollmentError("UNSEAL_FAILED", "sealed key failed authentication") from exc
        if not pki.keys_match(key, cert):
            raise EnrollmentError("KEY_MISMATCH", "sealed key does not match the certificate")
        return cert, key_der, _unb64(reply.get("challenge"), "challenge")

    async def _prove(self, call: Call, path: str, cert, key_der: bytes, challenge: bytes, request_id: str) -> bool:
        """Signs the challenge with the staged key. True: promoted. False: rejected (or left for recover())."""
        identity = pki.cert_identity(cert)
        cryptostats.count(cryptostats.SIGNATURE_SIGN)
        signature = pki.load_private_key_der(key_der).sign(
            proof_message(request_id, self.principal_id, self.role, identity.fingerprint, challenge))
        try:
            status, reply = await call("POST", path, {"signature": _b64(signature), "challenge": _b64(challenge)})
        except EnrollmentError as exc:
            if exc.code != UNREACHABLE:
                self._discard_staged()
            self._save(reason=exc.code)
            return False
        if status == 200 and isinstance(reply, dict) and reply.get("status") == "ACTIVE":
            self._promote()
            return True
        self._discard_staged()
        if self.state().get("status") != "ACTIVE":
            self._save(status="FAILED", reason=_error_code(reply, status))
        else:
            self._save(reason=_error_code(reply, status))
        return False

    # ------------------------------------------------------------------ renewal (over mTLS)
    def renewal_due(self, before: dt.timedelta = dt.timedelta(days=1)) -> bool:
        identity = self.identity()
        return identity is not None and identity.not_after - pki.utcnow() < before

    async def renew(self) -> bool:
        """Obtains a new key and certificate using the current one. On failure the current identity
        stays in use and False is returned."""
        await self.recover()
        client = self.mtls_client("security", self.config.security_id)
        base = self.config.security_mtls_url()

        async def call(method: str, path: str, body: Any = None) -> tuple[int, Any]:
            try:
                return await client.request(method, base + path, body)
            except PeerIdentityError as exc:
                raise EnrollmentError("SECURITY_IDENTITY", str(exc)) from exc
            except (aiohttp.ClientError, OSError, TimeoutError) as exc:
                raise EnrollmentError(UNREACHABLE, "Security Server unreachable") from exc

        try:
            request_id = str(uuid.uuid4())
            ephemeral = x25519.X25519PrivateKey.generate()
            try:
                status, reply = await call("POST", "/v1/certificates/renew", {
                    "requestId": request_id, "ephemeralPublicKey": _b64(ephemeral.public_key().public_bytes_raw())})
                if status != 200:
                    raise EnrollmentError(_error_code(reply, status), "renewal rejected")
                cert, key_der, challenge = self._open_issuance(reply, ephemeral, request_id)
            except EnrollmentError as exc:
                self._save(reason=exc.code)
                return False
            self._stage(cert, key_der, request_id)
            return await self._prove(call, f"/v1/certificates/renew/{request_id}/proof", cert, key_der, challenge,
                                     request_id)
        finally:
            await client.close()

    # ------------------------------------------------------------------ withdrawal / removal
    async def cancel(self) -> dict:
        """Withdraws a registration that has not completed (agent removed before approval)."""
        state = self.state()
        poll_secret = self.keystore.get(self.poll_name)
        if state.get("status") in POLLING_STATES and poll_secret is not None:
            status, reply = await self._call("DELETE", f"/v1/enrollment-requests/{state['requestId']}",
                                             headers={"X-Poll-Secret": poll_secret.decode()})
            if status != 200:
                raise EnrollmentError(_error_code(reply, status), "withdrawal rejected")
        self.keystore.delete(self.poll_name)
        self._discard_staged()
        return self._save(status="WITHDRAWN")

    def forget(self) -> None:
        """Deletes the local key material after Security confirmed decommissioning."""
        self.keystore.delete(self.key_name)
        self.keystore.delete(self.poll_name)
        self.cert_path.unlink(missing_ok=True)
        self._discard_staged()
        self._save(status="DECOMMISSIONED", serial=None, fingerprint=None, expiresAt=None)

    async def close(self) -> None:
        await self.security.close()

    # ------------------------------------------------------------------ decommission (over mTLS)
    async def decommission(self, reason: str, timeout_s: float = 50.0) -> dict:
        """Self-revocation; waits until Security confirms every NVR-side revocation, then forgets keys."""
        state = self.state()
        if state.get("status") in POLLING_STATES:
            await self.cancel()
            return {"status": "WITHDRAWN"}
        if self.identity() is None:
            self.forget()
            return {"status": "NOT_ENROLLED"}
        client = self.mtls_client("security", self.config.security_id)
        url = self.config.security_mtls_url() + "/v1/principals/self/decommission"
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        try:
            status, reply = await client.request("POST", url, {"reason": reason})
            if status != 200:
                raise EnrollmentError(_error_code(reply, status), "decommission rejected")
            while not reply.get("completed"):
                if loop.time() > deadline:
                    raise EnrollmentError("DECOMMISSION_PENDING", "NVR has not confirmed the revocation yet")
                await asyncio.sleep(0.5)
                status, reply = await client.request("GET", url)
                if status != 200:
                    raise EnrollmentError(_error_code(reply, status), "decommission status unavailable")
        except (PeerIdentityError, aiohttp.ClientError, OSError, TimeoutError) as exc:
            raise EnrollmentError(UNREACHABLE, "Security Server unreachable") from exc
        finally:
            await client.close()
        self.forget()
        return {"status": "DECOMMISSIONED"}


class EnrollmentRunner:
    """Background loop for agents: completes pending registrations and renews certificates."""

    def __init__(self, client: EnrollmentClient, poll_s: float = 2.0, renew_check_s: float = 60.0) -> None:
        self.client = client
        self.poll_s = poll_s
        self.renew_check_s = renew_check_s
        self.error: str | None = None
        self._wake = asyncio.Event()
        self._last_renew_check = 0.0

    def wake(self) -> None:
        self._wake.set()

    async def _renewal_requested(self) -> bool:
        client = self.client.mtls_client("security", self.client.config.security_id)
        try:
            status, me = await client.request("GET", self.client.config.security_mtls_url() + "/v1/principals/self")
        except (PeerIdentityError, aiohttp.ClientError, OSError, TimeoutError):
            return False
        finally:
            await client.close()
        return status == 200 and bool(me.get("renewalRequested"))

    async def step(self) -> None:
        await self.client.recover()
        if self.client.state().get("status") in POLLING_STATES:
            await self.client.poll()
        elif self.client.identity() is not None:
            now = asyncio.get_running_loop().time()
            if now - self._last_renew_check >= self.renew_check_s:
                self._last_renew_check = now
                if self.client.renewal_due() or await self._renewal_requested():
                    await self.client.renew()

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await self.step()
                self.error = None
            except EnrollmentError as exc:
                self.error = exc.code
            self._wake.clear()
            waiters = [asyncio.create_task(stop.wait()), asyncio.create_task(self._wake.wait())]
            await asyncio.wait(waiters, timeout=self.poll_s, return_when=asyncio.FIRST_COMPLETED)
            for waiter in waiters:
                waiter.cancel()
