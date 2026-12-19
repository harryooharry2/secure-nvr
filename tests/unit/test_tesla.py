"""TESLA schedule, chain and disclosure guard on a virtual clock (PRD P3.1/P3.2/P4.2)."""

import os

import pytest

from nvrproto.ids import new_uuid
from nvrproto.secret import SecretBytes
from nvrproto.tesla import (ChainHasher, ChainVerifier, DisclosureStatus, EarlyDisclosureError, HashChain,
                            Schedule, TeslaParams, chain_step_reference, mac_key)

MS = 1_000_000


def test_default_parameters_match_prd():
    params = TeslaParams()
    assert params.delta_ns == 50 * MS
    assert params.d == 2
    assert params.L == 72_000
    assert params.safety_margin_ns == 1 * MS


def test_schedule_formulas_prd_example():
    schedule = Schedule(T0=0, params=TeslaParams())
    # fragments sent at 12ms and 48ms are in interval 1 and become verifiable at 100ms
    assert schedule.interval(12 * MS) == 1
    assert schedule.interval(48 * MS) == 1
    assert schedule.interval(50 * MS) == 2
    assert schedule.start(1) == 0
    assert schedule.disclosure_time(1) == 100 * MS
    assert schedule.disclosure_time(1) - 12 * MS == 88 * MS
    assert schedule.disclosure_time(1) - 48 * MS == 52 * MS
    assert schedule.disclosable_upper(99 * MS) == 0
    assert schedule.disclosable_upper(100 * MS) == 1
    assert schedule.disclosable_upper(10 ** 15) == 72_000
    assert schedule.disclosable_upper(-5 * MS) == 0


def test_fast_chain_step_matches_cbor_reference():
    S, e = new_uuid(), new_uuid()
    x = os.urandom(32)
    assert ChainHasher(S, e).step(x) == chain_step_reference(S, e, x)


def test_chain_generation_links_to_anchor():
    params = TeslaParams(L=500)
    S = new_uuid()
    chain = HashChain(S, new_uuid(), params, SecretBytes(os.urandom(32)))
    chain.activate(0)
    hasher = ChainHasher(S, chain.e)
    a_10 = chain.disclose(10, chain.schedule.disclosure_time(10))
    assert hasher.iterate(a_10, 10) == chain.anchor
    a_500 = chain.disclose(500, chain.schedule.disclosure_time(500))
    assert hasher.iterate(a_500, 490) == a_10


def test_disclosure_guard_refuses_early_values():
    chain = HashChain.generate(new_uuid(), TeslaParams(L=100))
    with pytest.raises(EarlyDisclosureError):
        chain.disclose(1, 0)  # not activated
    chain.activate(T0=1_000 * MS)
    d_5 = chain.schedule.disclosure_time(5)
    with pytest.raises(EarlyDisclosureError):
        chain.disclose(5, d_5 - 1)
    assert len(chain.disclose(5, d_5)) == 32
    assert chain.checkpoint(d_5) == (0, chain.anchor)
    chain.last_disclosed = 5
    assert chain.checkpoint(d_5)[0] == 5


def test_mac_key_domain_separated_from_chain_value():
    S, e = new_uuid(), new_uuid()
    a = os.urandom(32)
    assert mac_key(S, e, 3, a) != a
    assert mac_key(S, e, 3, a) != mac_key(S, e, 4, a)
    assert mac_key(S, e, 3, a) != mac_key(new_uuid(), e, 3, a)


def test_chain_verifier_recovers_gap_and_rejects_fakes():
    params = TeslaParams(L=200)
    S = new_uuid()
    chain = HashChain.generate(S, params)
    chain.activate(0)
    verifier = ChainVerifier(S, chain.e, chain.schedule, chain.anchor)
    late = 10 ** 12
    fake = verifier.accept(3, os.urandom(32), late)
    assert fake.status is DisclosureStatus.INVALID and verifier.u == 0
    result = verifier.accept(3, chain.disclose(3, late), late)
    assert result.status is DisclosureStatus.ACCEPTED
    assert set(result.recovered) == {1, 2, 3}
    assert result.recovered[1] == chain.disclose(1, late)
    assert verifier.accept(2, chain.disclose(2, late), late).status is DisclosureStatus.STALE
    assert verifier.accept(3 + 33, chain.disclose(36, late), late).status is DisclosureStatus.GAP
    assert verifier.accept(3 + 32, chain.disclose(35, late), late).status is DisclosureStatus.ACCEPTED


def test_chain_verifier_flags_valid_value_seen_before_deadline():
    params = TeslaParams(L=50)
    S = new_uuid()
    chain = HashChain.generate(S, params)
    chain.activate(0)
    verifier = ChainVerifier(S, chain.e, chain.schedule, chain.anchor)
    leaked = chain._value(4)  # simulates a compromised/early value
    result = verifier.accept(4, leaked, chain.schedule.disclosure_time(4) - 1)
    assert result.status is DisclosureStatus.EARLY
    assert verifier.halted


def test_full_length_chain_generation_time():
    import time

    start = time.perf_counter()
    chain = HashChain.generate(new_uuid(), TeslaParams())
    elapsed = time.perf_counter() - start
    assert len(chain.anchor) == 32
    assert elapsed < 2.0
