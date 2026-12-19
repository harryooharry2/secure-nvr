"""TLS 1.3 contexts for server-auth TLS and mTLS.

Python's ssl module needs key files, so the private key is written PKCS#8-encrypted
with a random one-time password to a private temp directory, loaded, and deleted.
Python's ssl never accepts TLS 1.3 early data (0-RTT); session tickets are disabled.
"""

from __future__ import annotations

import os
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .pki import CertIdentity, cert_identity


def _load_chain(ctx: ssl.SSLContext, cert_pem: bytes, private_key, tmp_dir: Path | None) -> None:
    password = os.urandom(24).hex().encode()
    key_pem = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.BestAvailableEncryption(password))
    with tempfile.TemporaryDirectory(dir=str(tmp_dir) if tmp_dir else None) as workdir:
        cert_path = os.path.join(workdir, "cert.pem")
        key_path = os.path.join(workdir, "key.pem")
        for path, data in ((cert_path, cert_pem), (key_path, key_pem)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        ctx.load_cert_chain(cert_path, key_path, password=password)


def load_chain(ctx: ssl.SSLContext, cert_pem: bytes, private_key, tmp_dir: Path | None = None) -> None:
    """Replaces the context's certificate and key; later handshakes use the new identity."""
    _load_chain(ctx, cert_pem, private_key, tmp_dir)


def _harden(ctx: ssl.SSLContext) -> None:
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= ssl.OP_NO_COMPRESSION


def server_context(cert_pem: bytes, private_key, ca_pem: bytes | None, require_client_cert: bool,
                   tmp_dir: Path | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _harden(ctx)
    ctx.num_tickets = 0
    _load_chain(ctx, cert_pem, private_key, tmp_dir)
    if require_client_cert:
        if ca_pem is None:
            raise ValueError("mTLS requires a CA")
        ctx.load_verify_locations(cadata=ca_pem.decode())
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def client_context(ca_pem: bytes, cert_pem: bytes | None = None, private_key=None,
                   tmp_dir: Path | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _harden(ctx)
    ctx.load_verify_locations(cadata=ca_pem.decode())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if cert_pem is not None:
        _load_chain(ctx, cert_pem, private_key, tmp_dir)
    return ctx


def peer_certificate(ssl_object: ssl.SSLObject | ssl.SSLSocket | None) -> x509.Certificate | None:
    if ssl_object is None:
        return None
    der = ssl_object.getpeercert(binary_form=True)
    return x509.load_der_x509_certificate(der) if der else None


def peer_identity(ssl_object) -> CertIdentity | None:
    cert = peer_certificate(ssl_object)
    if cert is None:
        return None
    try:
        return cert_identity(cert)
    except ValueError:
        return None
