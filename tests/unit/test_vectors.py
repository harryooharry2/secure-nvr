"""Production nvrproto code reproduces contracts/vectors/protocol_vectors.json (independent reference)."""

import json
import os
from pathlib import Path

import pytest

from nvrproto import PROTOCOL_VERSION, SUITE
from nvrproto.aead import NONCE_PREFIX_UP, NONCE_PREFIX_VIEW, SealingKey
from nvrproto.cbor import CborError, dec
from nvrproto.clock import FakeClock
from nvrproto.enrollment import enroll_aad, enroll_info, proof_message
from nvrproto.envelope import ViewHeader, control, parse, parse_up, seal_up, seal_view
from nvrproto.ingest import IngestReject, IngestStream
from nvrproto.secret import SecretBytes
from nvrproto.tesla import ChainVerifier, DisclosureStatus, HashChain, Schedule, TeslaParams, mac_key
from nvrproto.verifier import Delivered, Rejected, Stage, ViewVerifier

VECTORS = json.loads((Path(__file__).parents[2] / "contracts/vectors/protocol_vectors.json").read_text())


def h(value: str) -> bytes:
    return bytes.fromhex(value)


@pytest.fixture(scope="module")
def v():
    return VECTORS


@pytest.fixture(scope="module")
def params(v):
    p = v["params"]
    return TeslaParams(delta_ns=p["deltaNs"], d=p["d"], L=p["L"])


def test_chain_values_and_mac_keys(v, params):
    S, e = h(v["ids"]["S"]), h(v["ids"]["e"])
    chain = HashChain(S, e, params, SecretBytes(h(v["chain"]["seed"])))
    assert chain.anchor.hex() == v["chain"]["A0"]
    for k, value in v["chain"]["values"].items():
        assert chain._value(int(k)).hex() == value
    for k, value in v["chain"]["kmac"].items():
        assert chain.mac_key(int(k)).hex() == value
        assert mac_key(S, e, int(k), h(v["chain"]["values"][k])).hex() == value


def test_schedule(v, params):
    schedule = Schedule(v["params"]["T0"], params)
    for row in v["schedule"]:
        i = schedule.interval(row["t_ns"])
        assert i == row["interval"]
        assert schedule.disclosure_time(i) == row["disclosureNs"]
        assert schedule.disclosable_upper(row["t_ns"]) == row["disclosable"]


def test_up_envelope(v):
    U = dec(h(v["up"]["message"]))[0]
    header = parse_up([U, b"\x00" * 16])[0]
    key = SealingKey(SecretBytes(h(v["up"]["key"])), NONCE_PREFIX_UP, 0)
    assert seal_up(key, header, h(v["up"]["fragment"])).hex() == v["up"]["message"]

    stream = IngestStream(header.S, header.C, header.stream_id, FakeClock(wall_ms=header.capture_ms))
    stream.offer_key(header.u, SecretBytes(h(v["up"]["key"])))
    stream.activate_key(header.u)
    with pytest.raises(IngestReject) as info:
        stream.verify(dec(h(v["errors"]["upTamperedCiphertext"]["message"])))
    assert info.value.stage == v["errors"]["upTamperedCiphertext"]["expect"]
    assert stream.verify(dec(h(v["up"]["message"]))).fragment.hex() == v["up"]["fragment"]


def booted_verifier(v, params, clock: FakeClock) -> ViewVerifier:
    ids, view = v["ids"], v["view"]
    S, M, e = h(ids["S"]), h(ids["M"]), h(ids["e"])
    r = os.urandom(32)
    boot = control("BOOT", PROTOCOL_VERSION, SUITE, S, M, r, 1, view["g"], h(view["key"]), e, v["params"]["T0"],
                   params.delta_ns, params.d, params.L, h(v["chain"]["A0"]), 0, h(v["chain"]["A0"]), 0,
                   clock.monotonic_ns())
    verifier = ViewVerifier(S, M, params, clock)
    candidate = verifier.check_boot(parse(boot)[1], r, 1)
    assert verifier.verify_boot_chain(candidate)
    verifier.install_boot(candidate)
    verifier.set_channels([[h(ids["C"]), h(ids["streamID"])]])
    return verifier


def test_view_envelope_and_verifier(v, params):
    view = v["view"]
    S, e = h(v["ids"]["S"]), h(v["ids"]["e"])
    header = ViewHeader.from_list(parse(h(view["message"]))[1][0])
    chain = HashChain(S, e, params, SecretBytes(h(v["chain"]["seed"])))
    key = SealingKey(SecretBytes(h(view["key"])), NONCE_PREFIX_VIEW, 0)
    fragment = h(v["up"]["fragment"])
    assert seal_view(key, chain.mac_key(header.i), header, fragment).hex() == view["message"]

    clock = FakeClock(start_ns=view["sendNs"] + 1_000_000)
    verifier = booted_verifier(v, params, clock)
    for raw in (h(v["errors"]["viewTamperedTau"]["message"]), h(view["message"])):
        assert verifier.on_data(parse(raw)[1], raw, clock.monotonic_ns()) == []  # waits for disclosure

    clock.set(Schedule(v["params"]["T0"], params).disclosure_time(view["i"]))
    wrong = parse(h(v["errors"]["discloseWrongValue"]["message"]))[1]
    assert [x.stage for x in verifier.on_disclose(wrong, clock.monotonic_ns())] == [Stage.CHAIN]
    events = verifier.on_disclose(parse(h(view["disclose"]))[1], clock.monotonic_ns())
    assert [x.stage for x in events if isinstance(x, Rejected)] == [Stage[v["errors"]["viewTamperedTau"]["expect"]]]
    assert [x.fragment for x in events if isinstance(x, Delivered)] == [fragment]


def test_disclosure_error_vector(v, params):
    S, e = h(v["ids"]["S"]), h(v["ids"]["e"])
    verifier = ChainVerifier(S, e, Schedule(v["params"]["T0"], params), h(v["chain"]["A0"]))
    fields = parse(h(v["errors"]["discloseWrongValue"]["message"]))[1]
    result = verifier.accept(fields[3], fields[4], v["params"]["T0"] + 10**12)
    assert result.status is DisclosureStatus[v["errors"]["discloseWrongValue"]["expect"]]


def test_enrollment_encodings(v):
    p = v["enroll"]
    assert enroll_info(p["requestId"]).hex() == p["info"]
    assert enroll_aad(p["principalId"], p["role"], p["fingerprint"]).hex() == p["aad"]
    assert proof_message(p["requestId"], p["principalId"], p["role"], p["fingerprint"],
                         h(p["challenge"])).hex() == p["proofMessage"]


@pytest.mark.parametrize("name", ["cborNonShortestInt", "cborIndefiniteArray", "cborMap"])
def test_cbor_error_vectors(v, name):
    with pytest.raises(CborError):
        dec(h(v["errors"][name]["message"]))
