"""First-run initialisation (`nvrctl setup`): local CA, Security and UI certificates, system config.

Private keys go to the macOS Keychain only; PEM files hold public certificates. The CA is
never added to any system trust store automatically (README explains the manual step).
"""

from __future__ import annotations

import datetime as dt
import os
import uuid
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from nvrproto import pki
from nvrproto.config import Paths, SystemConfig
from nvrproto.keystore import KeyStore

CA_KEY = "ca-key"
UI_KEY = "ui-tls"
UI_CERT_FILE = "ui.pem"
SECURITY_CERT_FILE = "security.pem"
SELF_RENEW_BEFORE = dt.timedelta(days=2)


def principal_key_name(role: str, principal_id: str) -> str:
    return f"{role}:{principal_id}"


def _write_public(path, data: bytes) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o644)
    tmp.replace(path)


@dataclass(frozen=True)
class BootstrapResult:
    config: SystemConfig
    created: bool


def initialize(paths: Paths, keystore: KeyStore) -> BootstrapResult:
    paths.ensure()
    if paths.config_file.exists():
        config = SystemConfig.load(paths)
        verify(paths, keystore, config)
        return BootstrapResult(config, False)

    ca_key, ca_cert = pki.create_ca()
    security_id = str(uuid.uuid4())
    security_key = ed25519.Ed25519PrivateKey.generate()
    security_cert = pki.issue_principal_cert(ca_key, ca_cert, security_key.public_key(), "security", security_id)
    ui_key = ec.generate_private_key(ec.SECP256R1())
    ui_cert = pki.issue_ui_cert(ca_key, ca_cert, ui_key.public_key())

    keystore.put(CA_KEY, pki.private_key_der(ca_key))
    keystore.put(principal_key_name("security", security_id), pki.private_key_der(security_key))
    keystore.put(UI_KEY, pki.private_key_der(ui_key))
    _write_public(paths.ca_cert, pki.cert_pem(ca_cert))
    _write_public(paths.pki_dir / SECURITY_CERT_FILE, pki.cert_pem(security_cert))
    _write_public(paths.pki_dir / UI_CERT_FILE, pki.cert_pem(ui_cert))

    config = SystemConfig(nvr_id=str(uuid.uuid4()), security_id=security_id, namespace=str(uuid.uuid4()),
                          ca_fingerprint=pki.fingerprint(ca_cert))
    config.save(paths)
    return BootstrapResult(config, True)


def verify(paths: Paths, keystore: KeyStore, config: SystemConfig) -> None:
    """Checks that the pinned CA, its Keychain key and the UI/Security certificates belong together."""
    ca_cert = pki.check_ca_pin(paths.ca_cert.read_bytes(), config.ca_fingerprint)
    ca_key_der = keystore.get(CA_KEY)
    if ca_key_der is None or not pki.keys_match(pki.load_private_key_der(ca_key_der), ca_cert):
        raise RuntimeError("CA private key missing from the Keychain or does not match ca.pem")
    for cert_file, key_name in ((UI_CERT_FILE, UI_KEY),
                                (SECURITY_CERT_FILE, principal_key_name("security", config.security_id))):
        cert = pki.load_cert((paths.pki_dir / cert_file).read_bytes())
        pki.verify_issued_by(cert, ca_cert)
        key_der = keystore.get(key_name)
        if key_der is None or not pki.keys_match(pki.load_private_key_der(key_der), cert):
            raise RuntimeError(f"Keychain key for {cert_file} is missing or does not match")


def load_ca(paths: Paths, keystore: KeyStore, config: SystemConfig):
    ca_cert = pki.check_ca_pin(paths.ca_cert.read_bytes(), config.ca_fingerprint)
    ca_key_der = keystore.get(CA_KEY)
    if ca_key_der is None:
        raise RuntimeError("CA private key missing from the Keychain; run `make setup`")
    ca_key = pki.load_private_key_der(ca_key_der)
    if not pki.keys_match(ca_key, ca_cert):
        raise RuntimeError("CA private key does not match ca.pem")
    return ca_key, ca_cert


def ensure_security_identity(paths: Paths, keystore: KeyStore, config: SystemConfig, ca_key, ca_cert,
                             renew_before: dt.timedelta = SELF_RENEW_BEFORE):
    """Returns Security's (certificate, key); re-issues them when missing, mismatched or near expiry."""
    key_name = principal_key_name("security", config.security_id)
    cert_path = paths.pki_dir / SECURITY_CERT_FILE
    key_der = keystore.get(key_name)
    if key_der is not None and cert_path.exists():
        cert = pki.load_cert(cert_path.read_bytes())
        key = pki.load_private_key_der(key_der)
        try:
            pki.verify_issued_by(cert, ca_cert)
            current = pki.keys_match(key, cert) and cert.not_valid_after_utc - pki.utcnow() > renew_before
        except (ValueError, TypeError, InvalidSignature):
            current = False
        if current:
            return cert, key
    key = ed25519.Ed25519PrivateKey.generate()
    cert = pki.issue_principal_cert(ca_key, ca_cert, key.public_key(), "security", config.security_id)
    keystore.put(key_name, pki.private_key_der(key))
    _write_public(cert_path, pki.cert_pem(cert))
    return cert, key


def load_ui_identity(paths: Paths, keystore: KeyStore):
    key_der = keystore.get(UI_KEY)
    if key_der is None:
        raise RuntimeError("UI TLS key missing from the Keychain; run `make setup`")
    return (paths.pki_dir / UI_CERT_FILE).read_bytes(), pki.load_private_key_der(key_der)
