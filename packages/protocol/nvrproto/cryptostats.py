"""Per-process counts of cryptographic operations (PRD AT-18).

Only operation names and counts are recorded, never keys, inputs or outputs. Signatures made
inside TLS handshakes (one per connection, in OpenSSL) are not visible here; application-level
signatures (enrollment proof, certificate issuance) are.
"""

from __future__ import annotations

from collections import Counter

AES_GCM_SEAL = "aesGcmSeal"
AES_GCM_OPEN = "aesGcmOpen"
HMAC_MAC_KEY = "hmacMacKey"
HMAC_MEDIA_TAG = "hmacMediaTag"
CHAIN_SHA256 = "chainSha256"
HPKE_SEAL = "hpkeSeal"
HPKE_OPEN = "hpkeOpen"
SIGNATURE_SIGN = "signatureSign"
SIGNATURE_VERIFY = "signatureVerify"

_calls: Counter[str] = Counter()


def count(operation: str, n: int = 1) -> None:
    _calls[operation] += n


def snapshot() -> dict[str, int]:
    names = (AES_GCM_SEAL, AES_GCM_OPEN, HMAC_MAC_KEY, HMAC_MEDIA_TAG, CHAIN_SHA256, HPKE_SEAL, HPKE_OPEN,
             SIGNATURE_SIGN, SIGNATURE_VERIFY)
    return {name: _calls[name] for name in names}
