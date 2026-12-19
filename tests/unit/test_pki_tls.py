"""Local CA, principal certificates and real TLS 1.3 mTLS handshakes over loopback."""

import asyncio
import ssl

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID

from nvrproto import ids, pki
from nvrproto.tlsctx import client_context, peer_identity, server_context


@pytest.fixture(scope="module")
def ca():
    return pki.create_ca()


def principal(ca, role):
    ca_key, ca_cert = ca
    key = ed25519.Ed25519PrivateKey.generate()
    principal_id = ids.new_uuid_str()
    return key, pki.issue_principal_cert(ca_key, ca_cert, key.public_key(), role, principal_id), principal_id


def test_ca_is_ecdsa_with_path_length_zero(ca):
    ca_key, ca_cert = ca
    assert isinstance(ca_key, ec.EllipticCurvePrivateKey)
    constraints = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca and constraints.path_length == 0


@pytest.mark.parametrize("role", pki.ROLES)
def test_principal_certificate_identity(ca, role):
    key, cert, principal_id = principal(ca, role)
    identity = pki.cert_identity(cert)
    assert (identity.role, identity.principal_id) == (role, principal_id)
    assert identity.fingerprint == pki.fingerprint(cert) and len(identity.fingerprint) == 64
    pki.verify_issued_by(cert, ca[1])
    assert pki.keys_match(key, cert)
    usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if role in pki.SERVER_ROLES:
        assert ExtendedKeyUsageOID.SERVER_AUTH in usages
        assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    else:
        assert ExtendedKeyUsageOID.SERVER_AUTH not in usages
        assert san.get_values_for_type(x509.DNSName) == []
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert lifetime.days == pki.PRINCIPAL_CERT_DAYS


def test_issue_rejects_bad_inputs(ca):
    ca_key, ca_cert = ca
    ed_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    with pytest.raises(ValueError):
        pki.issue_principal_cert(ca_key, ca_cert, ed_pub, "admin", ids.new_uuid_str())
    with pytest.raises(ValueError):
        pki.issue_principal_cert(ca_key, ca_cert, ed_pub, "camera", "not-a-uuid")
    with pytest.raises(ValueError):
        pki.issue_principal_cert(ca_key, ca_cert, ec.generate_private_key(ec.SECP256R1()).public_key(), "camera",
                                 ids.new_uuid_str())


def test_foreign_ca_and_pin_mismatch_are_rejected(ca):
    _, cert, _ = principal(ca, "camera")
    _, other_ca = pki.create_ca()
    with pytest.raises((InvalidSignature, ValueError, TypeError)):
        pki.verify_issued_by(cert, other_ca)
    assert pki.check_ca_pin(pki.cert_pem(ca[1]), pki.fingerprint(ca[1])) == ca[1]
    with pytest.raises(ValueError):
        pki.check_ca_pin(pki.cert_pem(ca[1]), pki.fingerprint(other_ca))
    assert not pki.keys_match(ed25519.Ed25519PrivateKey.generate(), cert)


def test_private_key_temp_files_are_removed(ca, tmp_path):
    key, cert, _ = principal(ca, "nvr")
    server_context(pki.cert_pem(cert), key, pki.cert_pem(ca[1]), True, tmp_dir=tmp_path)
    client_context(pki.cert_pem(ca[1]), pki.cert_pem(cert), key, tmp_dir=tmp_path)
    assert list(tmp_path.iterdir()) == []


async def handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext):
    """Returns (server-side peer identity or exception, negotiated TLS version or exception)."""
    seen: dict = {}

    async def handle(reader, writer):
        seen["peer"] = peer_identity(writer.get_extra_info("ssl_object"))
        try:
            data = await reader.read(4)
            writer.write(data)
            await writer.drain()
        except (ConnectionError, ssl.SSLError) as exc:
            seen["error"] = exc
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client_ctx,
                                                       server_hostname="localhost")
        version = writer.get_extra_info("ssl_object").version()
        writer.write(b"ping")
        await writer.drain()
        echoed = await asyncio.wait_for(reader.read(4), 2)
        writer.close()
        if echoed != b"ping":
            raise ConnectionError("server closed the connection")
        return seen.get("peer"), version
    finally:
        server.close()
        await server.wait_closed()


async def test_mtls_success_exposes_peer_identity(ca):
    nvr_key, nvr_cert, _ = principal(ca, "nvr")
    cam_key, cam_cert, cam_id = principal(ca, "camera")
    ca_pem = pki.cert_pem(ca[1])
    peer, version = await handshake(server_context(pki.cert_pem(nvr_cert), nvr_key, ca_pem, True),
                                    client_context(ca_pem, pki.cert_pem(cam_cert), cam_key))
    assert version == "TLSv1.3"
    assert (peer.role, peer.principal_id) == ("camera", cam_id)


async def test_mtls_rejects_client_without_certificate(ca):
    nvr_key, nvr_cert, _ = principal(ca, "nvr")
    ca_pem = pki.cert_pem(ca[1])
    with pytest.raises((ssl.SSLError, ConnectionError, asyncio.IncompleteReadError)):
        await handshake(server_context(pki.cert_pem(nvr_cert), nvr_key, ca_pem, True), client_context(ca_pem))


async def test_mtls_rejects_client_from_foreign_ca(ca):
    nvr_key, nvr_cert, _ = principal(ca, "nvr")
    rogue_ca = pki.create_ca("rogue")
    rogue_key, rogue_cert, _ = principal(rogue_ca, "camera")
    ca_pem = pki.cert_pem(ca[1])
    with pytest.raises((ssl.SSLError, ConnectionError, asyncio.IncompleteReadError)):
        await handshake(server_context(pki.cert_pem(nvr_cert), nvr_key, ca_pem, True),
                        client_context(ca_pem, pki.cert_pem(rogue_cert), rogue_key))


async def test_client_rejects_server_from_foreign_ca(ca):
    rogue_ca = pki.create_ca("rogue")
    rogue_key, rogue_cert, _ = principal(rogue_ca, "nvr")
    with pytest.raises(ssl.SSLCertVerificationError):
        await handshake(server_context(pki.cert_pem(rogue_cert), rogue_key, None, False),
                        client_context(pki.cert_pem(ca[1])))


async def test_tls12_client_is_refused(ca):
    nvr_key, nvr_cert, _ = principal(ca, "nvr")
    legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    legacy.load_verify_locations(cadata=pki.cert_pem(ca[1]).decode())
    legacy.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises((ssl.SSLError, ConnectionError)):
        await handshake(server_context(pki.cert_pem(nvr_cert), nvr_key, None, False), legacy)
