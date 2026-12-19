"""P1 enrollment and Security control plane over real TLS 1.3 / mTLS sockets (T02-05..T02-08, AT-02, AT-10)."""

import asyncio
import base64
import hashlib
import logging
import secrets
import uuid

import aiohttp
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from nvrproto import hpke, pki
from nvrproto.enrollment import UNREACHABLE, EnrollmentError, enroll_aad, enroll_info, proof_message
from nvrproto.tlsclient import PeerIdentityError, TlsClient
from security_env import APPROVER, StubNvrReceiver, start_security, wait_for
from security_server.server import SecurityServer

pytestmark = pytest.mark.integration


@pytest.fixture
async def env(tmp_path):
    env = await start_security(tmp_path.resolve())
    yield env
    await env.close()
    for leftover in env.paths.socket_dir.glob("*"):
        leftover.unlink()
    env.paths.socket_dir.rmdir()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class RawEnrollment:
    """Drives the enrollment API by hand to exercise misuse cases."""

    def __init__(self, env, role="camera"):
        self.env = env
        self.role = role
        self.principal_id = str(uuid.uuid4())
        self.request_id = str(uuid.uuid4())
        self.poll_secret = secrets.token_urlsafe(32)
        self.http = TlsClient(env.server.ca_pem, "security", env.config.security_id, tmp_dir=env.paths.tmp_dir)
        self.url = env.config.security_enroll_url()

    async def call(self, method, path, body=None, headers=None):
        return await self.http.request(method, self.url + path, body, headers)

    async def create(self):
        return await self.call("POST", "/v1/enrollment-requests", {
            "role": self.role, "principalId": self.principal_id, "requestId": self.request_id,
            "pollSecretHash": hashlib.sha256(self.poll_secret.encode()).hexdigest()})

    async def poll(self, secret=None):
        return await self.call("GET", f"/v1/enrollment-requests/{self.request_id}",
                               headers={"X-Poll-Secret": secret or self.poll_secret})

    async def enroll(self, token, ephemeral, **override):
        body = {"token": token, "principalId": self.principal_id, "role": self.role, "requestId": self.request_id,
                "ephemeralPublicKey": b64(ephemeral.public_key().public_bytes_raw()), **override}
        return await self.call("POST", "/v1/enrollments", body)

    async def approved_token(self):
        assert (await self.create())[0] == 201
        await self.env.approve(self.request_id)
        status, reply = await self.poll()
        assert status == 200 and reply["token"]
        return reply["token"]


# ---------------------------------------------------------------------- happy path
async def test_camera_enrollment_end_to_end(env):
    camera_id = str(uuid.uuid4())
    client = env.client("camera", camera_id)
    state = await client.request()
    assert state["status"] == "PENDING_REVIEW"

    status, overview = await env.ui_call("GET", "/v1/security/overview")
    assert status == 200
    pending = [r for r in overview["registrations"] if r["request_id"] == state["requestId"]]
    assert pending and pending[0]["status"] == "PENDING_REVIEW"
    assert (await client.poll())["status"] == "PENDING_REVIEW"

    await env.approve(state["requestId"], nvrId=env.config.nvr_id)
    state = await client.poll()
    assert state["status"] == "ACTIVE"

    identity = client.identity()
    assert identity is not None and identity.role == "camera" and identity.principal_id == camera_id
    assert env.keystore.get(f"camera:{camera_id}") is not None
    assert env.keystore.get(f"poll:camera:{camera_id}") is None
    assert b"PRIVATE KEY" not in client.cert_path.read_bytes()

    mtls = client.mtls_client("security", env.config.security_id)
    status, me = await mtls.request("GET", env.config.security_mtls_url() + "/v1/principals/self")
    await mtls.close()
    assert status == 200 and me["status"] == "ACTIVE" and me["assignment"] == env.config.nvr_id

    _, overview = await env.ui_call("GET", "/v1/security/overview")
    cert_rows = [c for c in overview["certificates"] if c["principal_id"] == camera_id]
    assert [c["status"] for c in cert_rows] == ["ACTIVE"]
    assert [e["kind"] for e in overview["outbox"]] == ["ASSIGNMENT"]
    actions = [a["action"] for a in (await env.ui_call("GET", f"/v1/security/audit?q={camera_id}"))[1]]
    assert {"ENROLL_REQUEST", "ENROLL_APPROVE", "TOKEN_DELIVERED", "CERT_ISSUED", "ENROLLED"} <= set(actions)


async def test_security_restart_keeps_identity_and_registry(env):
    serial = pki.serial_hex(env.server.cert)
    client = await env.enroll("manager", str(uuid.uuid4()))
    await env.server.stop()
    env.server.db.close()
    env.server = SecurityServer(env.paths, env.config, env.keystore)
    await env.server.start()
    assert pki.serial_hex(env.server.cert) == serial
    mtls = client.mtls_client("security", env.config.security_id)
    status, me = await mtls.request("GET", env.config.security_mtls_url() + "/v1/principals/self")
    await mtls.close()
    assert status == 200 and me["status"] == "ACTIVE"


# ---------------------------------------------------------------------- token and poll misuse
async def test_poll_secret_required_and_token_delivered_once(env):
    raw = RawEnrollment(env)
    assert (await raw.create())[0] == 201
    status, reply = await raw.poll()
    assert status == 200 and reply["status"] == "PENDING_REVIEW" and "token" not in reply
    assert (await raw.poll("wrong-secret"))[0] == 401
    await env.approve(raw.request_id)
    assert (await raw.poll("wrong-secret"))[0] == 401
    first = (await raw.poll())[1]
    second = (await raw.poll())[1]
    assert first["token"] and "token" not in second
    tokens = env.server.db.query("SELECT token_hash FROM enrollment_tokens")
    assert [r["token_hash"] for r in tokens] == [hashlib.sha256(first["token"].encode()).hexdigest()]
    await raw.http.close()


async def test_token_is_single_use_and_bound_to_request(env):
    raw = RawEnrollment(env)
    token = await raw.approved_token()
    eph = x25519.X25519PrivateKey.generate()
    assert (await raw.enroll(token, eph, principalId=str(uuid.uuid4())))[0] == 401
    assert (await raw.enroll(token, eph, role="manager"))[0] == 401
    assert (await raw.enroll(secrets.token_urlsafe(32), eph))[0] == 401
    status, issued = await raw.enroll(token, eph)
    assert status == 200
    status, reply = await raw.enroll(token, x25519.X25519PrivateKey.generate())
    assert status == 401 and reply["code"] == "TOKEN_INVALID"
    denied = env.server.db.query("SELECT * FROM audit_log WHERE action = 'ENROLL' AND result = 'DENIED'")
    assert len(denied) == 4
    await raw.http.close()


async def test_expired_token_rejected(env):
    raw = RawEnrollment(env)
    token = await raw.approved_token()
    env.server.db.execute("UPDATE enrollment_tokens SET expires_at_ms = 1")
    status, reply = await raw.enroll(token, x25519.X25519PrivateKey.generate())
    assert status == 401 and reply["code"] == "TOKEN_INVALID"
    await raw.http.close()


async def test_sealed_key_is_bound_to_request_and_identity(env):
    raw = RawEnrollment(env)
    eph = x25519.X25519PrivateKey.generate()
    status, issued = await raw.enroll(await raw.approved_token(), eph)
    assert status == 200
    sealed = base64.b64decode(issued["sealedKey"])
    info = enroll_info(raw.request_id)
    aad = enroll_aad(raw.principal_id, "camera", issued["fingerprint"])
    key = pki.load_private_key_der(hpke.open_sealed(eph, sealed, info, aad))
    assert pki.keys_match(key, pki.load_cert(issued["certificatePem"]))
    for bad_info, bad_aad in ((enroll_info(str(uuid.uuid4())), aad),
                              (info, enroll_aad(raw.principal_id, "manager", issued["fingerprint"]))):
        with pytest.raises(Exception):
            hpke.open_sealed(eph, sealed, bad_info, bad_aad)
    with pytest.raises(Exception):
        hpke.open_sealed(x25519.X25519PrivateKey.generate(), sealed, info, aad)
    await raw.http.close()


async def test_failed_proof_revokes_certificate(env):
    raw = RawEnrollment(env)
    eph = x25519.X25519PrivateKey.generate()
    status, issued = await raw.enroll(await raw.approved_token(), eph)
    challenge = base64.b64decode(issued["challenge"])
    wrong_key = ed25519.Ed25519PrivateKey.generate()
    signature = wrong_key.sign(proof_message(raw.request_id, raw.principal_id, "camera", issued["fingerprint"],
                                             challenge))
    status, reply = await raw.call("POST", f"/v1/enrollments/{raw.request_id}/proof",
                                   {"signature": b64(signature), "challenge": issued["challenge"]})
    assert status == 401 and reply["code"] == "PROOF_FAILED"
    cert = env.server.db.one("SELECT status, revoke_reason FROM certificates WHERE serial = ?", (issued["serial"],))
    assert (cert["status"], cert["revoke_reason"]) == ("REVOKED", "proof failed")
    request = env.server.db.one("SELECT status FROM enrollment_requests WHERE request_id = ?", (raw.request_id,))
    assert request["status"] == "FAILED"
    assert env.server.db.one("SELECT 1 FROM audit_log WHERE action = 'PROOF' AND result = 'DENIED'")

    key = pki.load_private_key_der(hpke.open_sealed(
        eph, base64.b64decode(issued["sealedKey"]), enroll_info(raw.request_id),
        enroll_aad(raw.principal_id, "camera", issued["fingerprint"])))
    good = key.sign(proof_message(raw.request_id, raw.principal_id, "camera", issued["fingerprint"], challenge))
    status, _ = await raw.call("POST", f"/v1/enrollments/{raw.request_id}/proof",
                               {"signature": b64(good), "challenge": issued["challenge"]})
    assert status == 404  # a failed proof cannot be retried; the agent must enroll again
    raw.request_id = str(uuid.uuid4())
    assert (await raw.create())[0] == 201
    await raw.http.close()


async def test_lost_proof_response_is_recovered(env):
    client = env.client("manager", str(uuid.uuid4()))
    state = await client.request()
    await env.approve(state["requestId"])
    real_call = client._call

    async def lossy_call(method, path, body=None, headers=None):
        reply = await real_call(method, path, body, headers)
        if path.endswith("/proof"):
            raise EnrollmentError(UNREACHABLE, "response lost")
        return reply

    client._call = lossy_call
    await client.poll()
    assert client.identity() is None and client.state()["staged"]
    client._call = real_call
    await client.recover()
    assert client.identity() is not None and not client.state()["staged"]
    assert env.keystore.get(client.staged_name) is None


# ---------------------------------------------------------------------- mTLS authorisation
async def test_mtls_requires_registered_active_certificate(env):
    url = env.config.security_mtls_url() + "/v1/principals/self"
    anonymous = TlsClient(env.server.ca_pem, "security", env.config.security_id, tmp_dir=env.paths.tmp_dir)
    with pytest.raises(aiohttp.ClientError):
        await anonymous.request("GET", url)
    await anonymous.close()

    foreign_ca_key, foreign_ca = pki.create_ca("Foreign CA")
    foreign_key = ed25519.Ed25519PrivateKey.generate()
    foreign = pki.issue_principal_cert(foreign_ca_key, foreign_ca, foreign_key.public_key(), "manager",
                                       str(uuid.uuid4()))
    impostor = TlsClient(env.server.ca_pem, "security", env.config.security_id, pki.cert_pem(foreign), foreign_key,
                         env.paths.tmp_dir)
    with pytest.raises(aiohttp.ClientError):
        await impostor.request("GET", url)
    await impostor.close()

    ca_key, ca_cert = env.server._ca_key, env.server.ca_cert
    rogue_key = ed25519.Ed25519PrivateKey.generate()
    unregistered = pki.issue_principal_cert(ca_key, ca_cert, rogue_key.public_key(), "manager", str(uuid.uuid4()))
    rogue = TlsClient(env.server.ca_pem, "security", env.config.security_id, pki.cert_pem(unregistered), rogue_key,
                      env.paths.tmp_dir)
    status, reply = await rogue.request("GET", url)
    assert status == 401 and reply["code"] == "UNKNOWN_CERTIFICATE"
    await rogue.close()

    client = await env.enroll("manager", str(uuid.uuid4()))
    mtls = client.mtls_client("security", env.config.security_id)
    assert (await mtls.request("GET", url))[0] == 200
    serial = client.identity().serial
    status, _ = await env.ui_call("POST", f"/v1/security/certificates/{serial}/revoke", {"reason": "test"})
    assert status == 200
    status, reply = await mtls.request("GET", url)  # same keep-alive client, re-checked per request
    assert status == 401 and reply["code"] == "CERTIFICATE_REVOKED"
    await mtls.close()


async def test_server_identity_is_pinned_by_role(env):
    wrong = TlsClient(env.server.ca_pem, "nvr", env.config.nvr_id, tmp_dir=env.paths.tmp_dir)
    with pytest.raises(PeerIdentityError):
        await wrong.request("GET", env.config.security_enroll_url() + "/v1/enrollment-requests/x")
    await wrong.close()
    wrong_id = TlsClient(env.server.ca_pem, "security", str(uuid.uuid4()), tmp_dir=env.paths.tmp_dir)
    with pytest.raises(PeerIdentityError):
        await wrong_id.request("GET", env.config.security_enroll_url() + "/v1/enrollment-requests/x")
    await wrong_id.close()


async def test_nvr_endpoints_only_for_registered_nvr(env):
    nvr = await env.enroll("nvr", env.config.nvr_id)
    camera = await env.enroll("camera", str(uuid.uuid4()))
    base = env.config.security_mtls_url()
    nvr_mtls = nvr.mtls_client("security", env.config.security_id)
    status, sync = await nvr_mtls.request("GET", base + "/v1/internal/grants")
    assert status == 200 and sync["nvrId"] == env.config.nvr_id and sync["leaseSeconds"] == 15
    assert sync["leaseExpiresAtMs"] - sync["serverTimeMs"] == 15_000
    assert env.config.security_id in sync["principals"]
    status, _ = await nvr_mtls.request("POST", base + "/v1/internal/camera-states", {"states": [
        {"cameraId": camera.principal_id, "connection": "CONNECTED", "fps": 30.0}]})
    assert status == 200
    cam_mtls = camera.mtls_client("security", env.config.security_id)
    assert (await cam_mtls.request("GET", base + "/v1/internal/grants"))[0] == 403
    for client in (nvr_mtls, cam_mtls):
        await client.close()
    other_nvr = env.client("nvr", str(uuid.uuid4()))
    with pytest.raises(EnrollmentError) as info:
        await other_nvr.request()
    assert info.value.code == "FORBIDDEN"


async def test_ui_api_requires_approver_role(env):
    for headers in ({}, {**APPROVER, "X-NVR-Roles": "camera_operator,viewer"}):
        status, reply = await env.ui_call("GET", "/v1/security/overview", headers=headers)
        assert status == 403 and reply["code"] == "FORBIDDEN"
    assert (await env.ui_call("GET", "/health", headers={}))[0] == 200


# ---------------------------------------------------------------------- grants and outbox (AT-10 control plane)
async def test_access_grant_revoke_delivered_in_order(env):
    nvr = await env.enroll("nvr", env.config.nvr_id)
    receiver = StubNvrReceiver(env)
    await receiver.start(nvr.identity())
    manager = await env.enroll("manager", str(uuid.uuid4()))
    base = env.config.security_mtls_url()
    mtls = manager.mtls_client("security", env.config.security_id)
    status, req = await mtls.request("POST", base + "/v1/access-requests", {"nvrId": env.config.nvr_id})
    assert status == 201 and req["status"] == "PENDING"
    assert (await mtls.request("POST", base + "/v1/access-requests", {"nvrId": env.config.nvr_id}))[1][
        "requestId"] == req["requestId"]

    path = f"/v1/access-requests/{req['requestId']}/decision"
    status, reply = await env.ui_call("POST", path, {"decision": "APPROVE", "version": 99})
    assert status == 409 and reply["code"] == "VERSION_CONFLICT"
    status, approved = await env.ui_call("POST", path, {"decision": "APPROVE", "version": 1,
                                                        "nvrId": env.config.nvr_id})
    assert status == 200 and approved["status"] == "APPROVED"
    grant_id = approved["grantId"]

    await wait_for(lambda: any(e["kind"] == "GRANT" for e in receiver.received))
    status, mine = await mtls.request("GET", base + "/v1/access-requests/mine")
    assert mine["grants"] == [{"nvrId": env.config.nvr_id, "status": "ACTIVE",
                               "authVersion": approved["notification"]["version"]}]

    receiver.fail = True
    status, grant = await env.ui_call("GET", f"/v1/grants/{grant_id}")
    status, revoking = await env.ui_call("POST", f"/v1/grants/{grant_id}/revoke",
                                         {"reason": "test", "version": grant["version"]})
    assert status == 202 and revoking["status"] == "REVOKING"
    await wait_for(lambda: env.server.db.one(
        "SELECT attempts FROM outbox WHERE event_id = ? AND attempts >= 2", (revoking["notification"]["eventId"],)),
        timeout_s=5)
    row = env.server.db.one("SELECT ack_at, last_error FROM outbox WHERE event_id = ?",
                            (revoking["notification"]["eventId"],))
    assert row["ack_at"] is None and "503" in row["last_error"]

    receiver.fail = False
    env.server.db.execute("UPDATE outbox SET next_attempt_ms = 0")
    env.server.dispatcher.kick()
    await wait_for(lambda: len(receiver.received) == 2)
    assert [(e["version"], e["kind"], e["payload"]["status"]) for e in receiver.received] == [
        (1, "GRANT", "ACTIVE"), (2, "GRANT", "REVOKED")]
    assert set(receiver.peers) == {("security", env.config.security_id)}

    assert (await env.ui_call("GET", f"/v1/grants/{grant_id}"))[1]["status"] == "REVOKING"
    nvr_mtls = nvr.mtls_client("security", env.config.security_id)
    status, _ = await nvr_mtls.request("POST", base + f"/v1/internal/grant-events/"
                                       f"{revoking['notification']['eventId']}/applied",
                                       {"version": receiver.received[-1]["version"], "viewKeyGeneration": 2})
    assert status == 200
    final = (await env.ui_call("GET", f"/v1/grants/{grant_id}"))[1]
    assert final["status"] == "REVOKED" and final["revokeCompletedAt"]
    for client in (mtls, nvr_mtls):
        await client.close()
    await receiver.stop()


# ---------------------------------------------------------------------- removal, renewal
async def test_camera_decommission_and_withdrawal(env):
    nvr = await env.enroll("nvr", env.config.nvr_id)
    receiver = StubNvrReceiver(env)
    await receiver.start(nvr.identity())
    camera = env.client("camera", str(uuid.uuid4()))
    state = await camera.request()
    await env.approve(state["requestId"], nvrId=env.config.nvr_id)
    await camera.poll()
    mtls = camera.mtls_client("security", env.config.security_id)
    url = env.config.security_mtls_url() + "/v1/principals/self/decommission"
    status, result = await mtls.request("POST", url, {"reason": "topology"})
    assert status == 200 and result["status"] in ("DECOMMISSIONING", "DECOMMISSIONED")

    for _ in range(100):
        if (await mtls.request("GET", url))[1]["completed"]:
            break
        await asyncio.sleep(0.05)
    assert (await mtls.request("GET", url))[1] == {"status": "DECOMMISSIONED", "pendingRevocation": 0,
                                                    "completed": True}
    assert [(e["kind"], e["payload"].get("status")) for e in receiver.received] == [
        ("ASSIGNMENT", "ASSIGNED"), ("CERT_REVOKED", None), ("ASSIGNMENT", "UNASSIGNED")]
    assert env.server.db.one("SELECT 1 FROM assignments WHERE camera_id = ?", (camera.principal_id,)) is None
    status, reply = await mtls.request("GET", env.config.security_mtls_url() + "/v1/principals/self")
    assert status == 401
    camera.forget()
    assert env.keystore.get(camera.key_name) is None and not camera.cert_path.exists()
    await mtls.close()

    pending = env.client("camera", str(uuid.uuid4()))
    state = await pending.request()
    await pending.cancel()
    row = env.server.db.one("SELECT status, reason FROM enrollment_requests WHERE request_id = ?",
                            (state["requestId"],))
    assert (row["status"], row["reason"]) == ("EXPIRED", "withdrawn")
    with pytest.raises(EnrollmentError) as info:
        await pending.request()  # a withdrawn identity cannot be registered again
    assert info.value.code == "DECOMMISSIONED"
    await receiver.stop()


async def test_certificate_renewal_supersedes_old_certificate(env):
    client = await env.enroll("manager", str(uuid.uuid4()))
    old = client.identity()
    old_mtls = client.mtls_client("security", env.config.security_id)
    assert await client.renew()
    new = client.identity()
    assert new.serial != old.serial and not pki.keys_match(old.private_key, pki.load_cert(new.cert_pem))
    rows = {r["serial"]: r["status"] for r in env.server.db.query(
        "SELECT serial, status FROM certificates WHERE principal_id = ?", (client.principal_id,))}
    assert rows == {old.serial: "SUPERSEDED", new.serial: "ACTIVE"}
    status, _ = await old_mtls.request("GET", env.config.security_mtls_url() + "/v1/principals/self")
    assert status == 401
    await old_mtls.close()


# ---------------------------------------------------------------------- AT-02 secrets never persisted or logged
async def test_no_secret_material_in_db_files_or_logs(env, caplog):
    caplog.set_level(logging.DEBUG)
    clients = [await env.enroll(role, pid) for role, pid in
               (("nvr", env.config.nvr_id), ("camera", str(uuid.uuid4())), ("manager", str(uuid.uuid4())))]
    raw = RawEnrollment(env)
    token = await raw.approved_token()
    await raw.enroll(token, x25519.X25519PrivateKey.generate())
    await raw.http.close()

    secrets_to_find = [token.encode()]
    for name in ["ca-key", "ui-tls", f"security:{env.config.security_id}"] + [c.key_name for c in clients]:
        der = env.keystore.get(name)
        assert der is not None
        raw_key = pki.load_private_key_der(der)
        secrets_to_find += [der, b64(der).encode()]
        if isinstance(raw_key, ed25519.Ed25519PrivateKey):
            seed = raw_key.private_bytes_raw()
            secrets_to_find += [seed, seed.hex().encode(), b64(seed).encode()]

    env.server.db.conn.execute("PRAGMA wal_checkpoint(FULL)")
    files = [p for p in env.paths.root.rglob("*") if p.is_file()]
    assert files
    for path in files:
        data = path.read_bytes()
        assert b"PRIVATE KEY" not in data, path
        for secret in secrets_to_find:
            assert secret not in data, path
    log_text = caplog.text.encode()
    for secret in secrets_to_find:
        assert secret not in log_text
