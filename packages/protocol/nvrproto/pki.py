"""Local CA and principal certificates.

CA: ECDSA P-256 (Chrome verifies the UI chain). Principals: Ed25519 keys with the
identity in SAN URI `urn:securenvr:<role>:<uuid>`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import os
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from . import cryptostats, ids

ROLES = ("security", "nvr", "camera", "manager")
SERVER_ROLES = ("security", "nvr")
URI_PREFIX = "urn:securenvr:"
PRINCIPAL_CERT_DAYS = 7


@dataclass(frozen=True)
class CertIdentity:
    role: str
    principal_id: str
    serial: str
    fingerprint: str
    not_after: dt.datetime


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_cert(pem: bytes | str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)


def private_key_der(key) -> bytes:
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def load_private_key_der(der: bytes):
    return serialization.load_der_private_key(der, password=None)


def public_key_raw(key) -> bytes:
    if isinstance(key, ed25519.Ed25519PublicKey):
        return key.public_bytes_raw()
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def create_ca(common_name: str = "Secure NVR Local CA", years: int = 10):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure NVR (local development)"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    now = utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365 * years))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _base_builder(ca_cert: x509.Certificate, subject: x509.Name, public_key, days: float):
    now = utcnow()
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_cert.subject).public_key(public_key)
        .serial_number(int.from_bytes(os.urandom(16), "big") >> 1)
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False)
    )


def issue_principal_cert(ca_key, ca_cert: x509.Certificate, public_key: ed25519.Ed25519PublicKey,
                         role: str, principal_id: str, days: float = PRINCIPAL_CERT_DAYS) -> x509.Certificate:
    if role not in ROLES:
        raise ValueError(f"unknown role {role}")
    if not ids.is_uuid(principal_id):
        raise ValueError("principal id must be a UUID")
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise ValueError("principal keys are Ed25519")
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure NVR"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, role),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{role}:{principal_id}"),
    ])
    names: list[x509.GeneralName] = [x509.UniformResourceIdentifier(f"{URI_PREFIX}{role}:{principal_id}")]
    usages = [ExtendedKeyUsageOID.CLIENT_AUTH]
    if role in SERVER_ROLES:
        names += [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        usages.append(ExtendedKeyUsageOID.SERVER_AUTH)
    builder = (
        _base_builder(ca_cert, subject, public_key, days)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    )
    cryptostats.count(cryptostats.SIGNATURE_SIGN)
    return builder.sign(ca_key, hashes.SHA256())


def issue_ui_cert(ca_key, ca_cert: x509.Certificate, public_key: ec.EllipticCurvePublicKey,
                  days: int = 365) -> x509.Certificate:
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure NVR"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Secure NVR Dashboard (localhost)"),
    ])
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    builder = (
        _base_builder(ca_cert, subject, public_key, days)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    )
    return builder.sign(ca_key, hashes.SHA256())


def cert_identity(cert: x509.Certificate) -> CertIdentity:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("certificate has no SAN") from exc
    uris = [u for u in san.get_values_for_type(x509.UniformResourceIdentifier) if u.startswith(URI_PREFIX)]
    if len(uris) != 1:
        raise ValueError("certificate must carry exactly one Secure NVR identity URI")
    role, _, principal_id = uris[0][len(URI_PREFIX):].partition(":")
    if role not in ROLES or not ids.is_uuid(principal_id):
        raise ValueError("invalid identity URI")
    return CertIdentity(role=role, principal_id=principal_id, serial=serial_hex(cert),
                        fingerprint=fingerprint(cert), not_after=cert.not_valid_after_utc)


def verify_issued_by(cert: x509.Certificate, ca_cert: x509.Certificate) -> None:
    cert.verify_directly_issued_by(ca_cert)


def keys_match(private_key, cert: x509.Certificate) -> bool:
    return public_key_raw(private_key.public_key()) == public_key_raw(cert.public_key())


def check_ca_pin(ca_pem: bytes, expected_fingerprint: str) -> x509.Certificate:
    cert = load_cert(ca_pem)
    if fingerprint(cert) != expected_fingerprint:
        raise ValueError("CA certificate does not match the pinned fingerprint")
    return cert
