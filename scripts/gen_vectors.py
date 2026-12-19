"""Generates contracts/vectors/protocol_vectors.json with a reference implementation.

Uses hashlib/hmac/AESGCM/cbor2 directly (not nvrproto), so tests/unit/test_vectors.py
cross-checks the production code against an independent computation.
All inputs are fixed public test values derived from labels; none is a real secret.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OUTPUT = Path(__file__).resolve().parents[1] / "contracts" / "vectors" / "protocol_vectors.json"
VERSION, SUITE = 2, 2
DELTA_NS, D, L = 50_000_000, 2, 8


def fixed(label: str, size: int) -> bytes:
    return hashlib.sha256(b"securenvr-test-vector/" + label.encode()).digest()[:size]


def enc(obj) -> bytes:
    return cbor2.dumps(obj, canonical=True)


def chain_values(S: bytes, e: bytes, seed: bytes) -> list[bytes]:
    values = [b""] * (L + 2)
    values[L + 1] = seed
    for i in range(L, -1, -1):
        values[i] = hashlib.sha256(enc(["NVR/chain/v2", S, e, values[i + 1]])).digest()
    return values


def build() -> dict:
    S, C, M = fixed("S", 16), fixed("C", 16), fixed("M", 16)
    stream_id, u, e = fixed("streamID", 16), fixed("u", 16), fixed("e", 16)
    seed, k_up, k_view = fixed("eta", 32), fixed("K_up", 32), fixed("K_view", 32)
    fragment = fixed("fragment", 32) * 2

    a = chain_values(S, e, seed)
    kmac = {i: hmac.new(a[i], enc(["NVR/TESLA/mac/v2", S, e, i]), hashlib.sha256).digest() for i in (1, 2, 3)}

    seq, kind = 0, 0  # the init fragment, so each receiver accepts it as the first message of a stream
    U = [VERSION, SUITE, "up", S, C, stream_id, u, seq, kind, 1_800_000_000_000, 0, 0]
    nonce_up = b"\x00\x00\x00\x01" + seq.to_bytes(8, "big")
    ct_up = AESGCM(k_up).encrypt(nonce_up, fragment, enc(U))
    up_message = enc([U, ct_up])
    tampered_up = enc([U, ct_up[:-1] + bytes([ct_up[-1] ^ 1])])

    T0 = 1_000_000_000_000
    i, q, g = 2, 7, 1
    send_ns = T0 + (i - 1) * DELTA_NS + 1_000_000
    H = [VERSION, SUITE, "view", S, C, stream_id, g, e, i, q, seq, kind, 1_800_000_000_000, send_ns, 0, 0]
    nonce_view = b"\x00\x00\x00\x02" + q.to_bytes(8, "big")
    ct_view = AESGCM(k_view).encrypt(nonce_view, fragment, enc(H))
    tau = hmac.new(kmac[i], enc(["NVR/media/v2", H, ct_view]), hashlib.sha256).digest()
    data_message = enc(["DATA", H, ct_view, tau])
    bad_tau = enc(["DATA", H, ct_view, tau[:-1] + bytes([tau[-1] ^ 1])])
    disclose = enc(["DISCLOSE", VERSION, S, e, i, a[i]])

    request_id, principal_id = "6f1c0e52-8a7b-4c39-9d2e-3b4a5c6d7e8f", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
    role, fingerprint, challenge = "camera", fixed("fingerprint", 32).hex(), fixed("challenge", 32)

    return {
        "enroll": {
            "requestId": request_id, "principalId": principal_id, "role": role, "fingerprint": fingerprint,
            "challenge": challenge.hex(),
            "info": enc(["NVR/enroll/v2", request_id]).hex(),
            "aad": enc([principal_id, role, fingerprint]).hex(),
            "proofMessage": enc(["NVR/enroll/proof/v2", request_id, principal_id, role, bytes.fromhex(fingerprint),
                                 challenge]).hex(),
        },
        "description": "Secure NVR protocol v2 fixed vectors. Hex strings; inputs are public test values.",
        "params": {"deltaNs": DELTA_NS, "d": D, "L": L, "T0": T0},
        "ids": {"S": S.hex(), "C": C.hex(), "M": M.hex(), "streamID": stream_id.hex(), "u": u.hex(), "e": e.hex()},
        "chain": {
            "seed": seed.hex(),
            "A0": a[0].hex(),
            "values": {str(k): a[k].hex() for k in range(1, L + 1)},
            "kmac": {str(k): v.hex() for k, v in kmac.items()},
        },
        "schedule": [
            {"t_ns": T0 + 12_000_000, "interval": 1, "disclosureNs": T0 + 100_000_000, "disclosable": 0},
            {"t_ns": T0 + 148_000_000, "interval": 3, "disclosureNs": T0 + 200_000_000, "disclosable": 1},
            {"t_ns": T0 + 10 * DELTA_NS, "interval": 11, "disclosureNs": T0 + 600_000_000, "disclosable": L},
        ],
        "up": {
            "key": k_up.hex(), "nonce": nonce_up.hex(), "aad": enc(U).hex(), "fragment": fragment.hex(),
            "ciphertext": ct_up.hex(), "message": up_message.hex(),
        },
        "view": {
            "key": k_view.hex(), "g": g, "i": i, "q": q, "sendNs": send_ns, "nonce": nonce_view.hex(),
            "aad": enc(H).hex(), "ciphertext": ct_view.hex(), "tau": tau.hex(), "message": data_message.hex(),
            "disclose": disclose.hex(),
        },
        "errors": {
            "upTamperedCiphertext": {"message": tampered_up.hex(), "expect": "TAG"},
            "viewTamperedTau": {"message": bad_tau.hex(), "expect": "HMAC"},
            "discloseWrongValue": {"message": enc(["DISCLOSE", VERSION, S, e, i, a[i + 1]]).hex(),
                                   "expect": "INVALID"},
            "cborNonShortestInt": {"message": "811805", "expect": "CBOR"},
            "cborIndefiniteArray": {"message": "9f01ff", "expect": "CBOR"},
            "cborMap": {"message": "81a0", "expect": "CBOR"},
        },
    }


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(build(), indent=2) + "\n")
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
