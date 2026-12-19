"""Security registry (PRD P1/P3/P5 control plane).

Enrollment: request (poll-secret hash) -> approver decision -> one-time token handed to the
polling agent -> HPKE-sealed Ed25519 key + certificate -> proof of possession -> ACTIVE.
Only hashes of tokens, poll secrets and challenges are stored. Grant and assignment
changes are written to a per-NVR versioned outbox in the same transaction.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
import logging
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from nvrproto import cryptostats, hpke, ids, pki
from nvrproto.config import SystemConfig
from nvrproto.db import Database
from nvrproto.enrollment import enroll_aad, enroll_info, proof_message
from nvrproto.errors import ApiError

log = logging.getLogger("security.registry")

ENROLL_ROLES = ("nvr", "camera", "manager")
TOKEN_TTL_MS = 10 * 60 * 1000
PROOF_TTL_S = 10 * 60
APPROVAL_TTL_S = 24 * 3600
DECOMMISSION_GRACE_S = 10 * 60
RENEW_BEFORE_S = 24 * 3600
AUDIT_RETENTION_DAYS = 30
MAX_PENDING_REQUESTS = 64


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def sha256_hex(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(value: Any, field: str, length: int | None = None) -> bytes:
    if not isinstance(value, str):
        raise ApiError(422, "INVALID_INPUT", f"{field} must be base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ApiError(422, "INVALID_INPUT", f"{field} must be base64") from exc
    if length is not None and len(raw) != length:
        raise ApiError(422, "INVALID_INPUT", f"{field} must be {length} bytes")
    return raw


def require_uuid(value: Any, field: str) -> str:
    if not ids.is_uuid(value):
        raise ApiError(422, "INVALID_INPUT", f"{field} must be a lowercase UUID")
    return value


@dataclass(frozen=True)
class Peer:
    """Authenticated mTLS client (certificate checked against the registry)."""
    role: str
    principal_id: str
    serial: str
    fingerprint: str


class Registry:
    def __init__(self, db: Database, config: SystemConfig, ca_key, ca_cert) -> None:
        self.db = db
        self.config = config
        self._ca_key = ca_key
        self.ca_cert = ca_cert
        self.ca_pem = pki.cert_pem(ca_cert).decode()
        self._ensure_nvr_principal()

    def _ensure_nvr_principal(self) -> None:
        now = utc_now()
        self.db.execute("INSERT OR IGNORE INTO principals (id, role, status, created_at, updated_at) "
                        "VALUES (?, 'nvr', 'PENDING', ?, ?)", (self.config.nvr_id, now, now))
        self.db.execute("INSERT OR IGNORE INTO nvr_versions (nvr_id, version) VALUES (?, 0)", (self.config.nvr_id,))

    def register_self(self, cert) -> None:
        """Records Security's own (CA-issued) certificate so the NVR can authorise it as a client."""
        identity = pki.cert_identity(cert)
        if identity.role != "security" or identity.principal_id != self.config.security_id:
            raise RuntimeError("Security certificate identity does not match the configuration")
        now = utc_now()
        spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.db.tx() as conn:
            conn.execute("INSERT INTO principals (id, role, status, created_at, updated_at) "
                         "VALUES (?, 'security', 'ACTIVE', ?, ?) ON CONFLICT(id) DO UPDATE SET status = 'ACTIVE', "
                         "updated_at = excluded.updated_at", (identity.principal_id, now, now))
            if conn.execute("SELECT 1 FROM certificates WHERE serial = ?", (identity.serial,)).fetchone():
                return
            conn.execute("UPDATE certificates SET status = 'SUPERSEDED', revoked_at = ?, revoke_reason = 'superseded' "
                         "WHERE principal_id = ? AND status = 'ACTIVE'", (now, identity.principal_id))
            conn.execute(
                "INSERT INTO certificates (serial, principal_id, role, subject, fingerprint, public_key_fp, "
                "not_before, expires_at, status, request_id, pem, created_at) "
                "VALUES (?, ?, 'security', ?, ?, ?, ?, ?, 'ACTIVE', 'self', ?, ?)",
                (identity.serial, identity.principal_id, cert.subject.rfc4514_string(), identity.fingerprint,
                 sha256_hex(spki), cert.not_valid_before_utc.isoformat(), cert.not_valid_after_utc.isoformat(),
                 pki.cert_pem(cert).decode(), now))
            self.audit("security", "SELF_CERT", "OK", identity.principal_id, key_id=identity.fingerprint, conn=conn)

    def maintenance(self) -> dict:
        """Expires unclaimed approvals, stale tokens and unproven certificates; purges old audit rows."""
        now = utc_now()
        proof_cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=PROOF_TTL_S)).isoformat()
        with self.db.tx() as conn:
            unproven = conn.execute(
                "UPDATE certificates SET status = 'REVOKED', revoked_at = ?, revoke_reason = 'proof timeout' "
                "WHERE status = 'PENDING_PROOF' AND created_at < ?", (now, proof_cutoff)).rowcount
            conn.execute("DELETE FROM enrollment_tokens WHERE consumed_at IS NULL AND expires_at_ms < ?",
                         (now_ms() - TOKEN_TTL_MS,))
            approvals = conn.execute("SELECT * FROM enrollment_requests WHERE status = 'APPROVED'").fetchall()
            expired = [r["request_id"] for r in approvals if self._approval_expired(r)]
            for request_id in expired:
                conn.execute("UPDATE enrollment_requests SET status = 'EXPIRED' WHERE request_id = ?", (request_id,))
        return {"unproven": unproven, "expiredApprovals": len(expired), "auditPurged": self.purge_audit()}

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, action: str, result: str, target: str | None = None, reason: str | None = None,
              request_id: str | None = None, key_id: str | None = None, conn=None) -> None:
        (conn or self.db).execute(
            "INSERT INTO audit_log (ts_utc, actor, target, action, result, reason_code, request_id, key_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (utc_now(), actor, target, action, result, reason, request_id, key_id))

    def purge_audit(self) -> int:
        cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=AUDIT_RETENTION_DAYS)).isoformat()
        return self.db.execute("DELETE FROM audit_log WHERE ts_utc < ?", (cutoff,)).rowcount

    def audit_entries(self, q: str | None, action: str | None, limit: int) -> list[dict]:
        sql = "SELECT * FROM audit_log WHERE 1 = 1"
        params: list = []
        if q:
            sql += " AND (actor LIKE ? OR target LIKE ? OR request_id LIKE ? OR key_id LIKE ? OR reason_code LIKE ?)"
            params += [f"%{q}%"] * 5
        if action:
            sql += " AND action = ?"
            params.append(action)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        return [dict(row) for row in self.db.query(sql, params)]

    # ------------------------------------------------------------------ outbox
    def _emit(self, conn, nvr_id: str, kind: str, payload: dict) -> tuple[str, int]:
        row = conn.execute("SELECT version FROM nvr_versions WHERE nvr_id = ?", (nvr_id,)).fetchone()
        version = (row["version"] if row else 0) + 1
        conn.execute("INSERT INTO nvr_versions (nvr_id, version) VALUES (?, ?) "
                     "ON CONFLICT(nvr_id) DO UPDATE SET version = excluded.version", (nvr_id, version))
        event_id = str(uuid.uuid4())
        now = utc_now()
        conn.execute("INSERT INTO outbox (event_id, nvr_id, version, kind, payload, effective_at, created_at) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)", (event_id, nvr_id, version, kind, json.dumps(payload), now, now))
        return event_id, version

    def pending_events(self, nvr_id: str) -> list[dict]:
        return [dict(r) for r in self.db.query(
            "SELECT * FROM outbox WHERE nvr_id = ? AND ack_at IS NULL ORDER BY version", (nvr_id,))]

    def unconfirmed_revocations(self, nvr_id: str, now: int) -> list[dict]:
        """Acknowledged revocation events whose 'applied' report has not arrived by their re-confirm time."""
        return [dict(r) for r in self.db.query(
            "SELECT o.* FROM outbox o JOIN grants g ON g.revoke_event_id = o.event_id "
            "WHERE o.nvr_id = ? AND o.ack_at IS NOT NULL AND o.applied_at IS NULL AND g.status = 'REVOKING' "
            "AND o.next_attempt_ms <= ? ORDER BY o.version", (nvr_id, now))]

    def record_delivery(self, event_id: str, ack_status: str | None, error: str | None, retry_ms: int) -> None:
        """`retry_ms` is the next attempt after a failure, or the re-confirm time after an acknowledgement."""
        if ack_status is not None:
            self.db.execute("UPDATE outbox SET ack_at = ?, ack_status = ?, last_error = NULL, next_attempt_ms = ?, "
                            "attempts = attempts + 1 WHERE event_id = ?", (utc_now(), ack_status, retry_ms, event_id))
        else:
            self.db.execute("UPDATE outbox SET attempts = attempts + 1, last_error = ?, next_attempt_ms = ? "
                            "WHERE event_id = ?", (error[:300] if error else None, retry_ms, event_id))

    # ------------------------------------------------------------------ P1 enrollment
    def create_enrollment_request(self, body: dict) -> dict:
        role = body.get("role")
        if role not in ENROLL_ROLES:
            raise ApiError(422, "INVALID_INPUT", "role must be nvr, camera or manager")
        principal_id = require_uuid(body.get("principalId"), "principalId")
        request_id = require_uuid(body.get("requestId"), "requestId")
        poll_hash = body.get("pollSecretHash")
        if not isinstance(poll_hash, str) or len(poll_hash) != 64 or poll_hash.strip("0123456789abcdef"):
            raise ApiError(422, "INVALID_INPUT", "pollSecretHash must be lowercase SHA-256 hex")
        if role == "nvr" and principal_id != self.config.nvr_id:
            raise ApiError(403, "FORBIDDEN", "unknown NVR identity")
        now = utc_now()
        with self.db.tx() as conn:
            pending = conn.execute("SELECT COUNT(*) AS n FROM enrollment_requests "
                                   "WHERE status = 'PENDING_REVIEW'").fetchone()["n"]
            if pending >= MAX_PENDING_REQUESTS:
                raise ApiError(429, "TOO_MANY_REQUESTS", "too many registrations are awaiting review",
                               retryable=True)
            existing = conn.execute("SELECT * FROM enrollment_requests WHERE request_id = ?", (request_id,)).fetchone()
            if existing is not None:
                if (existing["principal_id"], existing["role"], existing["poll_secret_hash"]) != (
                        principal_id, role, poll_hash):
                    raise ApiError(409, "REQUEST_CONFLICT", "requestId already used")
                return {"requestId": request_id, "status": existing["status"]}
            principal = conn.execute("SELECT role, status FROM principals WHERE id = ?", (principal_id,)).fetchone()
            if principal is not None:
                if principal["role"] != role:
                    raise ApiError(409, "ROLE_CONFLICT", "principal id is registered with another role")
                if principal["status"] == "ACTIVE":
                    raise ApiError(409, "ALREADY_ENROLLED", "principal is already enrolled; renew instead")
                if principal["status"] == "DECOMMISSIONED":
                    raise ApiError(409, "DECOMMISSIONED", "principal id was decommissioned")
            else:
                conn.execute("INSERT INTO principals (id, role, status, created_at, updated_at) "
                             "VALUES (?, ?, 'PENDING', ?, ?)", (principal_id, role, now, now))
            conn.execute("UPDATE enrollment_requests SET status = 'EXPIRED', reason = 'superseded' "
                         "WHERE principal_id = ? AND status IN ('PENDING_REVIEW','APPROVED')", (principal_id,))
            conn.execute("INSERT INTO enrollment_requests (request_id, principal_id, role, status, poll_secret_hash, "
                         "created_at) VALUES (?, ?, ?, 'PENDING_REVIEW', ?, ?)",
                         (request_id, principal_id, role, poll_hash, now))
            self.audit(f"{role}:{principal_id}", "ENROLL_REQUEST", "OK", principal_id, request_id=request_id,
                       conn=conn)
        return {"requestId": request_id, "status": "PENDING_REVIEW"}

    def poll_enrollment(self, request_id: str, poll_secret: str | None) -> dict:
        row = self.db.one("SELECT * FROM enrollment_requests WHERE request_id = ?", (request_id,))
        if row is None or not poll_secret or not hmac.compare_digest(sha256_hex(poll_secret),
                                                                      row["poll_secret_hash"]):
            raise ApiError(401, "UNAUTHENTICATED", "unknown request or poll secret")
        status = row["status"]
        if status == "APPROVED" and self._approval_expired(row):
            self.db.execute("UPDATE enrollment_requests SET status = 'EXPIRED' WHERE request_id = ?", (request_id,))
            return {"requestId": request_id, "status": "EXPIRED"}
        if status == "APPROVED" and not row["token_delivered"]:
            token = secrets.token_urlsafe(32)
            with self.db.tx() as conn:
                claimed = conn.execute("UPDATE enrollment_requests SET token_delivered = 1 "
                                       "WHERE request_id = ? AND token_delivered = 0", (request_id,)).rowcount
                if claimed != 1:
                    return {"requestId": request_id, "status": status}
                conn.execute("INSERT INTO enrollment_tokens (token_hash, request_id, principal_id, role, expires_at_ms) "
                             "VALUES (?, ?, ?, ?, ?)", (sha256_hex(token), request_id, row["principal_id"],
                                                        row["role"], now_ms() + TOKEN_TTL_MS))
                self.audit(f"{row['role']}:{row['principal_id']}", "TOKEN_DELIVERED", "OK", row["principal_id"],
                           request_id=request_id, conn=conn)
            return {"requestId": request_id, "status": status, "token": token,
                    "expiresAtMs": now_ms() + TOKEN_TTL_MS}
        return {"requestId": request_id, "status": status, "reason": row["reason"]}

    def cancel_enrollment(self, request_id: str, poll_secret: str | None) -> dict:
        """An agent that never finished enrolling withdraws its request (topology removal)."""
        row = self.db.one("SELECT * FROM enrollment_requests WHERE request_id = ?", (request_id,))
        if row is None or not poll_secret or not hmac.compare_digest(sha256_hex(poll_secret),
                                                                      row["poll_secret_hash"]):
            raise ApiError(401, "UNAUTHENTICATED", "unknown request or poll secret")
        with self.db.tx() as conn:
            conn.execute("UPDATE enrollment_requests SET status = 'EXPIRED', reason = 'withdrawn' "
                         "WHERE request_id = ? AND status IN ('PENDING_REVIEW','APPROVED')", (request_id,))
            conn.execute("UPDATE enrollment_tokens SET consumed_at = ? WHERE request_id = ? AND consumed_at IS NULL",
                         (utc_now(), request_id))
            conn.execute("UPDATE principals SET status = 'DECOMMISSIONED', updated_at = ? "
                         "WHERE id = ? AND status = 'PENDING' AND role != 'nvr'", (utc_now(), row["principal_id"]))
            self.audit(f"{row['role']}:{row['principal_id']}", "ENROLL_WITHDRAW", "OK", row["principal_id"],
                       request_id=request_id, conn=conn)
        return {"requestId": request_id, "status": "WITHDRAWN"}

    @staticmethod
    def _approval_expired(row) -> bool:
        decided = row["decided_at"]
        if not decided:
            return False
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(decided.replace("Z", "+00:00"))
        return age.total_seconds() > APPROVAL_TTL_S

    def decide_enrollment(self, request_id: str, body: dict, actor: str) -> dict:
        decision = body.get("decision")
        if decision not in ("APPROVE", "DENY"):
            raise ApiError(422, "INVALID_INPUT", "decision must be APPROVE or DENY")
        reason = body.get("reason") or None
        if reason is not None and (not isinstance(reason, str) or len(reason) > 300):
            raise ApiError(422, "INVALID_INPUT", "reason must be a short text")
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM enrollment_requests WHERE request_id = ?", (request_id,)).fetchone()
            if row is None:
                raise ApiError(404, "NOT_FOUND", "unknown enrollment request")
            if row["status"] != "PENDING_REVIEW":
                raise ApiError(409, "ALREADY_DECIDED", f"request is {row['status']}")
            nvr_id = None
            if decision == "APPROVE" and row["role"] == "camera":
                nvr_id = body.get("nvrId") or self.config.nvr_id
                if nvr_id != self.config.nvr_id:
                    raise ApiError(422, "UNKNOWN_NVR", "cameras can only be assigned to the local NVR")
            status = "APPROVED" if decision == "APPROVE" else "DENIED"
            conn.execute("UPDATE enrollment_requests SET status = ?, reason = ?, nvr_id = ?, decided_by = ?, "
                         "decided_at = ? WHERE request_id = ?", (status, reason, nvr_id, actor, utc_now(), request_id))
            self.audit(actor, f"ENROLL_{decision}", "OK", row["principal_id"], reason, request_id, conn=conn)
        return {"requestId": request_id, "status": status}

    def _issue(self, conn, request_id: str, principal_id: str, role: str, ephemeral_raw: bytes) -> dict:
        """Generates the principal key, certificate and HPKE-sealed key; the key object is dropped here."""
        ephemeral = x25519.X25519PublicKey.from_public_bytes(ephemeral_raw)
        key = ed25519.Ed25519PrivateKey.generate()
        cert = pki.issue_principal_cert(self._ca_key, self.ca_cert, key.public_key(), role, principal_id)
        fingerprint = pki.fingerprint(cert)
        sealed = hpke.seal(ephemeral, pki.private_key_der(key), enroll_info(request_id),
                           enroll_aad(principal_id, role, fingerprint))
        del key
        challenge = secrets.token_bytes(32)
        spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        conn.execute(
            "INSERT INTO certificates (serial, principal_id, role, subject, fingerprint, public_key_fp, not_before, "
            "expires_at, status, request_id, challenge_hash, pem, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_PROOF', ?, ?, ?, ?)",
            (pki.serial_hex(cert), principal_id, role, cert.subject.rfc4514_string(), fingerprint, sha256_hex(spki),
             cert.not_valid_before_utc.isoformat(), cert.not_valid_after_utc.isoformat(), request_id,
             sha256_hex(challenge), pki.cert_pem(cert).decode(), utc_now()))
        return {"certificatePem": pki.cert_pem(cert).decode(), "caPem": self.ca_pem, "sealedKey": b64(sealed),
                "challenge": b64(challenge), "fingerprint": fingerprint, "serial": pki.serial_hex(cert)}

    def enroll(self, body: dict) -> dict:
        token = body.get("token")
        principal_id = require_uuid(body.get("principalId"), "principalId")
        request_id = require_uuid(body.get("requestId"), "requestId")
        role = body.get("role")
        ephemeral_raw = unb64(body.get("ephemeralPublicKey"), "ephemeralPublicKey", 32)
        if not isinstance(token, str) or not token:
            raise ApiError(401, "TOKEN_INVALID", "token is invalid, used or expired")
        issued: dict | None = None
        with self.db.tx() as conn:
            consumed = conn.execute(
                "UPDATE enrollment_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL "
                "AND expires_at_ms > ? AND request_id = ? AND principal_id = ? AND role = ?",
                (utc_now(), sha256_hex(token), now_ms(), request_id, principal_id, role)).rowcount
            request = conn.execute("SELECT status FROM enrollment_requests WHERE request_id = ?",
                                   (request_id,)).fetchone()
            if consumed == 1 and request is not None and request["status"] == "APPROVED":
                issued = self._issue(conn, request_id, principal_id, role, ephemeral_raw)
                self.audit(f"{role}:{principal_id}", "CERT_ISSUED", "OK", principal_id, request_id=request_id,
                           key_id=issued["fingerprint"], conn=conn)
            else:
                self.audit(f"{role}:{principal_id}", "ENROLL", "DENIED", principal_id, "TOKEN_INVALID", request_id,
                           conn=conn)
        if issued is None:
            raise ApiError(401, "TOKEN_INVALID", "token is invalid, used or expired")
        return issued

    def complete_proof(self, request_id: str, body: dict, renewing: Peer | None = None) -> dict:
        signature = unb64(body.get("signature"), "signature", 64)
        challenge = unb64(body.get("challenge"), "challenge", 32)
        with self.db.tx() as conn:
            cert_row = conn.execute("SELECT * FROM certificates WHERE request_id = ? AND status = 'PENDING_PROOF'",
                                    (request_id,)).fetchone()
            if cert_row is None or (renewing is not None and cert_row["principal_id"] != renewing.principal_id):
                raise ApiError(404, "NOT_FOUND", "no certificate awaiting proof for this request")
            principal_id, role, fingerprint = cert_row["principal_id"], cert_row["role"], cert_row["fingerprint"]
            created = dt.datetime.fromisoformat(cert_row["created_at"].replace("Z", "+00:00"))
            expired = (dt.datetime.now(dt.timezone.utc) - created).total_seconds() > PROOF_TTL_S
            cert = pki.load_cert(cert_row["pem"])
            valid = not expired and hmac.compare_digest(sha256_hex(challenge), cert_row["challenge_hash"])
            if valid:
                cryptostats.count(cryptostats.SIGNATURE_VERIFY)
                try:
                    cert.public_key().verify(signature, proof_message(request_id, principal_id, role, fingerprint,
                                                                      challenge))
                except InvalidSignature:
                    valid = False
            if not valid:
                conn.execute("UPDATE certificates SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? "
                             "WHERE serial = ?", (utc_now(), "proof failed", cert_row["serial"]))
                conn.execute("UPDATE enrollment_requests SET status = 'FAILED', reason = 'proof failed' "
                             "WHERE request_id = ?", (request_id,))
                self.audit(f"{role}:{principal_id}", "PROOF", "DENIED", principal_id, "PROOF_FAILED", request_id,
                           fingerprint, conn=conn)
        if not valid:
            raise ApiError(401, "PROOF_FAILED", "proof of possession failed; enroll again")
        with self.db.tx() as conn:
            request = conn.execute("SELECT status, nvr_id FROM enrollment_requests WHERE request_id = ?",
                                   (request_id,)).fetchone()
            principal = conn.execute("SELECT status FROM principals WHERE id = ?", (principal_id,)).fetchone()
            allowed = ("ACTIVE",) if renewing else ("PENDING", "REVOKED")
            if request["status"] != "APPROVED" or principal["status"] not in allowed:
                raise ApiError(409, "NOT_ALLOWED", "registration was withdrawn or the principal is not active")
            if conn.execute("UPDATE certificates SET status = 'ACTIVE', challenge_hash = NULL "
                            "WHERE serial = ? AND status = 'PENDING_PROOF'", (cert_row["serial"],)).rowcount != 1:
                raise ApiError(409, "PROOF_RACE", "certificate state changed during proof")
            now = utc_now()
            conn.execute("UPDATE certificates SET status = 'SUPERSEDED', revoked_at = ?, revoke_reason = 'superseded' "
                         "WHERE principal_id = ? AND status = 'ACTIVE' AND serial != ?",
                         (now, principal_id, cert_row["serial"]))
            conn.execute("UPDATE principals SET status = 'ACTIVE', renewal_requested = 0, updated_at = ? "
                         "WHERE id = ?", (now, principal_id))
            conn.execute("UPDATE enrollment_requests SET status = 'COMPLETED' WHERE request_id = ?", (request_id,))
            if role == "camera" and request["nvr_id"]:
                self._assign(conn, principal_id, request["nvr_id"], "enrollment")
            self.audit(f"{role}:{principal_id}", "RENEWED" if renewing else "ENROLLED", "OK", principal_id,
                       request_id=request_id, key_id=fingerprint, conn=conn)
        return {"status": "ACTIVE", "serial": cert_row["serial"], "fingerprint": fingerprint}

    def renew(self, peer: Peer, body: dict) -> dict:
        request_id = require_uuid(body.get("requestId"), "requestId")
        ephemeral_raw = unb64(body.get("ephemeralPublicKey"), "ephemeralPublicKey", 32)
        with self.db.tx() as conn:
            if conn.execute("SELECT 1 FROM enrollment_requests WHERE request_id = ?", (request_id,)).fetchone():
                raise ApiError(409, "REQUEST_CONFLICT", "requestId already used")
            conn.execute("INSERT INTO enrollment_requests (request_id, principal_id, role, status, poll_secret_hash, "
                         "token_delivered, reason, decided_by, decided_at, created_at) "
                         "VALUES (?, ?, ?, 'APPROVED', '-', 1, 'renewal', ?, ?, ?)",
                         (request_id, peer.principal_id, peer.role, f"{peer.role}:{peer.principal_id}", utc_now(),
                          utc_now()))
            issued = self._issue(conn, request_id, peer.principal_id, peer.role, ephemeral_raw)
            self.audit(f"{peer.role}:{peer.principal_id}", "RENEW_ISSUED", "OK", peer.principal_id,
                       request_id=request_id, key_id=issued["fingerprint"], conn=conn)
        return issued

    # ------------------------------------------------------------------ mTLS peer checks
    def authenticate_peer(self, identity: pki.CertIdentity | None, allow_decommissioned: bool = False) -> Peer:
        if identity is None:
            raise ApiError(401, "UNAUTHENTICATED", "client certificate required")
        row = self.db.one("SELECT c.status, c.revoke_reason, c.revoked_at, c.expires_at, p.status AS principal_status "
                          "FROM certificates c JOIN principals p ON p.id = c.principal_id "
                          "WHERE c.serial = ? AND c.fingerprint = ? AND c.principal_id = ? AND c.role = ?",
                          (identity.serial, identity.fingerprint, identity.principal_id, identity.role))
        if row is None:
            raise ApiError(401, "UNKNOWN_CERTIFICATE", "certificate is not registered")
        if row["status"] == "ACTIVE" and row["principal_status"] == "ACTIVE":
            return Peer(identity.role, identity.principal_id, identity.serial, identity.fingerprint)
        if allow_decommissioned and row["principal_status"] == "DECOMMISSIONED" and \
                row["revoke_reason"] == "decommissioned":
            revoked = dt.datetime.fromisoformat(row["revoked_at"].replace("Z", "+00:00"))
            if (dt.datetime.now(dt.timezone.utc) - revoked).total_seconds() < DECOMMISSION_GRACE_S:
                return Peer(identity.role, identity.principal_id, identity.serial, identity.fingerprint)
        raise ApiError(401, "CERTIFICATE_REVOKED", "certificate is not active")

    def principal_self(self, peer: Peer) -> dict:
        principal = self.db.one("SELECT status, renewal_requested FROM principals WHERE id = ?", (peer.principal_id,))
        cert = self.db.one("SELECT expires_at FROM certificates WHERE serial = ?", (peer.serial,))
        assignment = self.db.one("SELECT nvr_id FROM assignments WHERE camera_id = ?", (peer.principal_id,))
        expires = dt.datetime.fromisoformat(cert["expires_at"])
        due = (expires - dt.datetime.now(dt.timezone.utc)).total_seconds() < RENEW_BEFORE_S
        return {"principalId": peer.principal_id, "role": peer.role, "status": principal["status"],
                "renewalRequested": bool(principal["renewal_requested"]) or due, "expiresAt": cert["expires_at"],
                "serial": peer.serial, "assignment": assignment["nvr_id"] if assignment else None}

    # ------------------------------------------------------------------ certificates
    def revoke_certificate(self, serial: str, reason: str, actor: str) -> dict:
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM certificates WHERE serial = ?", (serial,)).fetchone()
            if row is None:
                raise ApiError(404, "NOT_FOUND", "unknown certificate")
            if row["status"] not in ("ACTIVE", "PENDING_PROOF"):
                raise ApiError(409, "NOT_ACTIVE", f"certificate is {row['status']}")
            self._revoke_cert(conn, row, reason or "revoked by approver")
            remaining = conn.execute("SELECT 1 FROM certificates WHERE principal_id = ? AND status = 'ACTIVE'",
                                     (row["principal_id"],)).fetchone()
            if remaining is None and row["role"] != "security":
                conn.execute("UPDATE principals SET status = 'REVOKED', updated_at = ? WHERE id = ?",
                             (utc_now(), row["principal_id"]))
                if row["role"] == "manager":
                    self._revoke_grants(conn, row["principal_id"], "certificate revoked", actor)
            self.audit(actor, "CERT_REVOKE", "OK", row["principal_id"], reason, key_id=row["fingerprint"], conn=conn)
        return {"serial": serial, "status": "REVOKED"}

    def _revoke_cert(self, conn, row, reason: str) -> None:
        conn.execute("UPDATE certificates SET status = 'REVOKED', revoked_at = ?, revoke_reason = ? WHERE serial = ?",
                     (utc_now(), reason, row["serial"]))
        if row["status"] == "ACTIVE":
            self._emit(conn, self.config.nvr_id, "CERT_REVOKED",
                       {"principalId": row["principal_id"], "serial": row["serial"], "role": row["role"]})

    def request_renewal(self, serial: str, actor: str) -> dict:
        row = self.db.one("SELECT principal_id, status FROM certificates WHERE serial = ?", (serial,))
        if row is None or row["status"] != "ACTIVE":
            raise ApiError(404, "NOT_FOUND", "no active certificate with this serial")
        self.db.execute("UPDATE principals SET renewal_requested = 1, updated_at = ? WHERE id = ?",
                        (utc_now(), row["principal_id"]))
        self.audit(actor, "RENEW_REQUEST", "OK", row["principal_id"])
        return {"serial": serial, "renewalRequested": True}

    # ------------------------------------------------------------------ assignments
    def _assign(self, conn, camera_id: str, nvr_id: str, actor: str) -> None:
        conn.execute("INSERT INTO assignments (camera_id, nvr_id, assigned_by, assigned_at) VALUES (?, ?, ?, ?) "
                     "ON CONFLICT(camera_id) DO UPDATE SET nvr_id = excluded.nvr_id, assigned_by = excluded.assigned_by,"
                     " assigned_at = excluded.assigned_at", (camera_id, nvr_id, actor, utc_now()))
        self._emit(conn, nvr_id, "ASSIGNMENT", {"cameraId": camera_id, "status": "ASSIGNED"})

    def assign(self, body: dict, actor: str) -> dict:
        camera_id = require_uuid(body.get("cameraId"), "cameraId")
        nvr_id = body.get("nvrId")
        if nvr_id != self.config.nvr_id:
            raise ApiError(422, "UNKNOWN_NVR", "cameras can only be assigned to the local NVR")
        with self.db.tx() as conn:
            camera = conn.execute("SELECT status FROM principals WHERE id = ? AND role = 'camera'",
                                  (camera_id,)).fetchone()
            if camera is None or camera["status"] != "ACTIVE":
                raise ApiError(409, "NOT_ACTIVE", "camera is not enrolled")
            self._assign(conn, camera_id, nvr_id, actor)
            version = conn.execute("SELECT version FROM nvr_versions WHERE nvr_id = ?", (nvr_id,)).fetchone()["version"]
            self.audit(actor, "ASSIGN", "OK", camera_id, conn=conn)
        return {"cameraId": camera_id, "nvrId": nvr_id, "version": version}

    # ------------------------------------------------------------------ access approvals and grants
    def create_access_request(self, peer: Peer, body: dict) -> dict:
        if peer.role != "manager":
            raise ApiError(403, "FORBIDDEN", "only Managers request access")
        nvr_id = body.get("nvrId")
        if nvr_id != self.config.nvr_id:
            raise ApiError(422, "UNKNOWN_NVR", "unknown NVR")
        request_id = body.get("requestId") or str(uuid.uuid4())
        require_uuid(request_id, "requestId")
        with self.db.tx() as conn:
            grant = conn.execute("SELECT status FROM grants WHERE manager_id = ? AND nvr_id = ?",
                                 (peer.principal_id, nvr_id)).fetchone()
            if grant is not None and grant["status"] == "ACTIVE":
                return {"requestId": None, "status": "APPROVED"}
            pending = conn.execute("SELECT request_id FROM access_requests WHERE manager_id = ? AND nvr_id = ? "
                                   "AND status = 'PENDING'", (peer.principal_id, nvr_id)).fetchone()
            if pending is not None:
                return {"requestId": pending["request_id"], "status": "PENDING"}
            if conn.execute("SELECT 1 FROM access_requests WHERE request_id = ?", (request_id,)).fetchone():
                raise ApiError(409, "REQUEST_CONFLICT", "requestId already used")
            conn.execute("INSERT INTO access_requests (request_id, manager_id, nvr_id, status, version, created_at) "
                         "VALUES (?, ?, ?, 'PENDING', 1, ?)", (request_id, peer.principal_id, nvr_id, utc_now()))
            self.audit(f"manager:{peer.principal_id}", "ACCESS_REQUEST", "OK", nvr_id, request_id=request_id,
                       conn=conn)
        return {"requestId": request_id, "status": "PENDING"}

    def my_access(self, peer: Peer) -> dict:
        requests = [dict(r) for r in self.db.query(
            "SELECT request_id, nvr_id, status, reason, created_at, decided_at FROM access_requests "
            "WHERE manager_id = ? ORDER BY created_at DESC LIMIT 10", (peer.principal_id,))]
        grants = [{"nvrId": r["nvr_id"], "status": r["status"], "authVersion": r["auth_version"]}
                  for r in self.db.query("SELECT nvr_id, status, auth_version FROM grants WHERE manager_id = ?",
                                         (peer.principal_id,))]
        return {"requests": requests, "grants": grants}

    def decide_access(self, request_id: str, body: dict, actor: str) -> dict:
        decision = body.get("decision")
        if decision not in ("APPROVE", "DENY"):
            raise ApiError(422, "INVALID_INPUT", "decision must be APPROVE or DENY")
        version = body.get("version")
        reason = body.get("reason") or None
        with self.db.tx() as conn:
            row = conn.execute("SELECT * FROM access_requests WHERE request_id = ?", (request_id,)).fetchone()
            if row is None:
                raise ApiError(404, "NOT_FOUND", "unknown access request")
            if row["status"] != "PENDING":
                raise ApiError(409, "ALREADY_DECIDED", f"request is {row['status']}")
            if version != row["version"]:
                raise ApiError(409, "VERSION_CONFLICT", f"request version is {row['version']}")
            nvr_id = body.get("nvrId", row["nvr_id"])
            if nvr_id != row["nvr_id"]:
                raise ApiError(422, "UNKNOWN_NVR", "approval must target the requested NVR")
            manager = conn.execute("SELECT status FROM principals WHERE id = ?", (row["manager_id"],)).fetchone()
            if decision == "APPROVE" and (manager is None or manager["status"] != "ACTIVE"):
                raise ApiError(409, "NOT_ACTIVE", "Manager is not enrolled")
            status = "APPROVED" if decision == "APPROVE" else "DENIED"
            conn.execute("UPDATE access_requests SET status = ?, reason = ?, decided_by = ?, decided_at = ?, "
                         "version = version + 1 WHERE request_id = ?", (status, reason, actor, utc_now(), request_id))
            result: dict = {"requestId": request_id, "status": status}
            if decision == "APPROVE":
                grant_id, event_id, nvr_version = self._activate_grant(conn, row["manager_id"], nvr_id)
                result |= {"grantId": grant_id, "notification": {"eventId": event_id, "version": nvr_version}}
            self.audit(actor, f"ACCESS_{decision}", "OK", row["manager_id"], reason, request_id, conn=conn)
        return result

    def _activate_grant(self, conn, manager_id: str, nvr_id: str) -> tuple[str, str, int]:
        now = utc_now()
        grant = conn.execute("SELECT grant_id, version FROM grants WHERE manager_id = ? AND nvr_id = ?",
                             (manager_id, nvr_id)).fetchone()
        grant_id = grant["grant_id"] if grant else str(uuid.uuid4())
        event_id, nvr_version = self._emit(conn, nvr_id, "GRANT",
                                           {"managerId": manager_id, "grantId": grant_id, "status": "ACTIVE"})
        if grant is None:
            conn.execute("INSERT INTO grants (grant_id, manager_id, nvr_id, status, version, auth_version, created_at, "
                         "updated_at) VALUES (?, ?, ?, 'ACTIVE', 1, ?, ?, ?)",
                         (grant_id, manager_id, nvr_id, nvr_version, now, now))
        else:
            conn.execute("UPDATE grants SET status = 'ACTIVE', version = version + 1, auth_version = ?, "
                         "revoke_reason = NULL, revoke_event_id = NULL, revoke_completed_at = NULL, updated_at = ? "
                         "WHERE grant_id = ?", (nvr_version, now, grant_id))
        return grant_id, event_id, nvr_version

    def revoke_grant(self, grant_id: str, body: dict, actor: str) -> dict:
        reason = body.get("reason") or "revoked by approver"
        with self.db.tx() as conn:
            grant = conn.execute("SELECT * FROM grants WHERE grant_id = ?", (grant_id,)).fetchone()
            if grant is None:
                raise ApiError(404, "NOT_FOUND", "unknown grant")
            if grant["status"] != "ACTIVE":
                raise ApiError(409, "NOT_ACTIVE", f"grant is {grant['status']}")
            if body.get("version") != grant["version"]:
                raise ApiError(409, "VERSION_CONFLICT", f"grant version is {grant['version']}")
            event_id = self._start_revocation(conn, grant, reason)
            self.audit(actor, "GRANT_REVOKE", "OK", grant["manager_id"], reason, conn=conn)
        return {"grantId": grant_id, "status": "REVOKING", "notification": {"eventId": event_id}}

    def _start_revocation(self, conn, grant, reason: str) -> str:
        event_id, nvr_version = self._emit(conn, grant["nvr_id"], "GRANT", {
            "managerId": grant["manager_id"], "grantId": grant["grant_id"], "status": "REVOKED"})
        conn.execute("UPDATE grants SET status = 'REVOKING', version = version + 1, auth_version = ?, "
                     "revoke_reason = ?, revoke_event_id = ?, updated_at = ? WHERE grant_id = ?",
                     (nvr_version, reason, event_id, utc_now(), grant["grant_id"]))
        return event_id

    def _revoke_grants(self, conn, manager_id: str, reason: str, actor: str) -> int:
        grants = conn.execute("SELECT * FROM grants WHERE manager_id = ? AND status = 'ACTIVE'",
                              (manager_id,)).fetchall()
        for grant in grants:
            self._start_revocation(conn, grant, reason)
        conn.execute("UPDATE access_requests SET status = 'CANCELLED', version = version + 1 "
                     "WHERE manager_id = ? AND status = 'PENDING'", (manager_id,))
        return len(grants)

    def grant(self, grant_id: str) -> dict:
        row = self.db.one("SELECT * FROM grants WHERE grant_id = ?", (grant_id,))
        if row is None:
            raise ApiError(404, "NOT_FOUND", "unknown grant")
        return {"grantId": grant_id, "managerId": row["manager_id"], "nvrId": row["nvr_id"], "status": row["status"],
                "version": row["version"], "revokeCompletedAt": row["revoke_completed_at"]}

    # ------------------------------------------------------------------ NVR interface
    def require_nvr(self, peer: Peer) -> None:
        if peer.role != "nvr" or peer.principal_id != self.config.nvr_id:
            raise ApiError(403, "FORBIDDEN", "only the registered NVR may call this endpoint")

    def nvr_sync(self, peer: Peer, lease_seconds: int) -> dict:
        self.require_nvr(peer)
        nvr_id = peer.principal_id
        now = now_ms()
        expires = now + lease_seconds * 1000
        self.db.execute("INSERT INTO nvr_leases (nvr_id, last_sync_ms, lease_expires_ms) VALUES (?, ?, ?) "
                        "ON CONFLICT(nvr_id) DO UPDATE SET last_sync_ms = excluded.last_sync_ms, "
                        "lease_expires_ms = excluded.lease_expires_ms", (nvr_id, now, expires))
        version = self.db.one("SELECT version FROM nvr_versions WHERE nvr_id = ?", (nvr_id,))["version"]
        grants = [{"managerId": r["manager_id"], "grantId": r["grant_id"],
                   "status": "ACTIVE" if r["status"] == "ACTIVE" else "REVOKED", "grantVersion": r["auth_version"]}
                  for r in self.db.query("SELECT * FROM grants WHERE nvr_id = ?", (nvr_id,))]
        cameras = [r["camera_id"] for r in self.db.query(
            "SELECT a.camera_id FROM assignments a JOIN principals p ON p.id = a.camera_id "
            "WHERE a.nvr_id = ? AND p.status = 'ACTIVE'", (nvr_id,))]
        principals: dict[str, dict] = {}
        for r in self.db.query("SELECT p.id, p.role, c.serial FROM principals p JOIN certificates c "
                               "ON c.principal_id = p.id WHERE p.status = 'ACTIVE' AND c.status = 'ACTIVE' "
                               "AND p.role IN ('camera','manager','security')"):
            principals.setdefault(r["id"], {"role": r["role"], "activeSerials": []})["activeSerials"].append(r["serial"])
        return {"nvrId": nvr_id, "version": version, "grants": grants, "cameras": cameras, "principals": principals,
                "leaseExpiresAtMs": expires, "leaseSeconds": lease_seconds, "serverTimeMs": now}

    def camera_states(self, peer: Peer, body: dict) -> dict:
        self.require_nvr(peer)
        states = body.get("states")
        if not isinstance(states, list) or len(states) > 64:
            raise ApiError(422, "INVALID_INPUT", "states must be a list")
        now = now_ms()
        with self.db.tx() as conn:
            for s in states:
                if not isinstance(s, dict) or not ids.is_uuid(s.get("cameraId")):
                    raise ApiError(422, "INVALID_INPUT", "bad camera state")
                conn.execute(
                    "INSERT INTO camera_states (camera_id, nvr_id, connection, input_type, fps, bitrate_bps, "
                    "last_rx_ms, errors, reported_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(camera_id) DO UPDATE SET nvr_id = excluded.nvr_id, connection = excluded.connection,"
                    " input_type = excluded.input_type, fps = excluded.fps, bitrate_bps = excluded.bitrate_bps, "
                    "last_rx_ms = excluded.last_rx_ms, errors = excluded.errors, "
                    "reported_at_ms = excluded.reported_at_ms",
                    (s["cameraId"], peer.principal_id, str(s.get("connection", "UNKNOWN"))[:32],
                     s.get("inputType"), s.get("fps"), s.get("bitrateBps"), s.get("lastRxMs"), s.get("errors"), now))
        return {"receivedAtMs": now}

    def event_applied(self, peer: Peer, event_id: str, body: dict) -> dict:
        self.require_nvr(peer)
        with self.db.tx() as conn:
            event = conn.execute("SELECT * FROM outbox WHERE event_id = ? AND nvr_id = ?",
                                 (event_id, peer.principal_id)).fetchone()
            if event is None:
                raise ApiError(404, "NOT_FOUND", "unknown event")
            if body.get("version") != event["version"]:
                raise ApiError(409, "VERSION_CONFLICT", "event version mismatch")
            now = utc_now()
            conn.execute("UPDATE outbox SET applied_at = COALESCE(applied_at, ?), ack_at = COALESCE(ack_at, ?), "
                         "ack_status = COALESCE(ack_status, 'APPLIED') WHERE event_id = ?", (now, now, event_id))
            conn.execute("UPDATE grants SET status = 'REVOKED', revoke_completed_at = ?, updated_at = ? "
                         "WHERE revoke_event_id = ? AND status = 'REVOKING'", (now, now, event_id))
            self.audit(f"nvr:{peer.principal_id}", "EVENT_APPLIED", "OK", event_id,
                       key_id=f"g={body.get('viewKeyGeneration')}", conn=conn)
        return {"ok": True}

    # ------------------------------------------------------------------ self-decommission
    def decommission(self, peer: Peer, reason: str | None) -> dict:
        with self.db.tx() as conn:
            principal = conn.execute("SELECT status FROM principals WHERE id = ?", (peer.principal_id,)).fetchone()
            if principal["status"] == "DECOMMISSIONED":
                return self._decommission_state(conn, peer)
            now = utc_now()
            conn.execute("UPDATE principals SET status = 'DECOMMISSIONED', updated_at = ? WHERE id = ?",
                         (now, peer.principal_id))
            for cert in conn.execute("SELECT * FROM certificates WHERE principal_id = ? AND status IN "
                                     "('ACTIVE','PENDING_PROOF')", (peer.principal_id,)).fetchall():
                self._revoke_cert(conn, cert, "decommissioned")
            if peer.role == "manager":
                self._revoke_grants(conn, peer.principal_id, "decommissioned", f"manager:{peer.principal_id}")
            if peer.role == "camera":
                assignment = conn.execute("SELECT nvr_id FROM assignments WHERE camera_id = ?",
                                          (peer.principal_id,)).fetchone()
                if assignment is not None:
                    conn.execute("DELETE FROM assignments WHERE camera_id = ?", (peer.principal_id,))
                    self._emit(conn, assignment["nvr_id"], "ASSIGNMENT",
                               {"cameraId": peer.principal_id, "status": "UNASSIGNED"})
            self.audit(f"{peer.role}:{peer.principal_id}", "DECOMMISSION", "OK", peer.principal_id,
                       reason or "self", key_id=peer.fingerprint, conn=conn)
            return self._decommission_state(conn, peer)

    def decommission_status(self, peer: Peer) -> dict:
        with self.db.tx() as conn:
            return self._decommission_state(conn, peer)

    def _decommission_state(self, conn, peer: Peer) -> dict:
        unacked = conn.execute(
            "SELECT COUNT(*) AS n FROM outbox WHERE ack_at IS NULL AND (payload LIKE ? OR payload LIKE ?)",
            (f'%"principalId": "{peer.principal_id}"%', f'%"{peer.principal_id}"%')).fetchone()["n"]
        revoking = conn.execute("SELECT COUNT(*) AS n FROM grants WHERE manager_id = ? AND status = 'REVOKING'",
                                (peer.principal_id,)).fetchone()["n"]
        pending = unacked + revoking
        return {"status": "DECOMMISSIONED" if pending == 0 else "DECOMMISSIONING", "pendingRevocation": pending,
                "completed": pending == 0}

    # ------------------------------------------------------------------ overview (no secrets)
    def overview(self) -> dict:
        q = self.db.query
        lease = self.db.one("SELECT * FROM nvr_leases WHERE nvr_id = ?", (self.config.nvr_id,))
        return {
            "nvrId": self.config.nvr_id,
            "caFingerprint": self.config.ca_fingerprint,
            "principals": [dict(r) for r in q("SELECT id, role, status, renewal_requested, created_at, updated_at "
                                              "FROM principals ORDER BY role, created_at")],
            "certificates": [dict(r) for r in q(
                "SELECT serial, principal_id, role, fingerprint, not_before, expires_at, status, revoked_at, "
                "revoke_reason FROM certificates ORDER BY created_at DESC LIMIT 200")],
            "registrations": [dict(r) for r in q(
                "SELECT request_id, principal_id, role, status, nvr_id, reason, decided_by, decided_at, created_at "
                "FROM enrollment_requests ORDER BY (status = 'PENDING_REVIEW') DESC, created_at DESC LIMIT 100")],
            "assignments": [dict(r) for r in q("SELECT * FROM assignments")],
            "accessRequests": [dict(r) for r in q(
                "SELECT * FROM access_requests ORDER BY (status = 'PENDING') DESC, created_at DESC LIMIT 100")],
            "grants": [dict(r) for r in q("SELECT * FROM grants ORDER BY updated_at DESC")],
            "outbox": [dict(r) for r in q(
                "SELECT event_id, nvr_id, version, kind, payload, created_at, attempts, next_attempt_ms, last_error, "
                "ack_at, ack_status, applied_at FROM outbox ORDER BY version DESC LIMIT 50")],
            "nvrVersion": self.db.one("SELECT version FROM nvr_versions WHERE nvr_id = ?",
                                      (self.config.nvr_id,))["version"],
            "cameraStates": [dict(r) for r in q("SELECT * FROM camera_states")],
            "nvrLease": dict(lease) if lease else None,
            "serverTimeMs": now_ms(),
            "crypto": cryptostats.snapshot(),
        }
