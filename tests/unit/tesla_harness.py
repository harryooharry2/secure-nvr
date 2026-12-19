"""Publisher/verifier pair on a virtual clock for TESLA unit and acceptance tests."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from nvrproto.clock import FakeClock
from nvrproto.envelope import KIND_INIT, KIND_MEDIA, parse
from nvrproto.ids import new_uuid
from nvrproto.publisher import Envelope, PublisherCore
from nvrproto.tesla import HashChain, TeslaParams
from nvrproto.verifier import Delivered, ViewVerifier

MS = 1_000_000


@dataclass
class Harness:
    params: TeslaParams = field(default_factory=lambda: TeslaParams(L=400))
    clock: FakeClock = field(default_factory=FakeClock)
    S: bytes = field(default_factory=new_uuid)
    M: bytes = field(default_factory=new_uuid)
    cameras: list[bytes] = field(default_factory=lambda: [new_uuid(), new_uuid()])
    streams: dict = field(default_factory=dict)
    seqs: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.T0 = self.clock.monotonic_ns()
        self.publisher = PublisherCore(self.S, self.params, self.clock, g=1)
        self.chain = HashChain.generate(self.S, self.params)
        self.publisher.install_chain(self.chain, self.T0)
        self.verifier = ViewVerifier(self.S, self.M, self.params, self.clock)
        for camera in self.cameras:
            self.streams[camera] = new_uuid()
            self.seqs[camera] = 0

    def boot(self, version: int = 1) -> None:
        r = os.urandom(32)
        _, fields = parse(self.publisher.boot(self.M, r, version))
        candidate = self.verifier.check_boot(fields, r, version)
        assert self.verifier.verify_boot_chain(candidate)
        self.verifier.install_boot(candidate)
        self.verifier.set_channels([[camera, self.streams[camera]] for camera in self.cameras])

    def seal(self, camera: bytes, kind: int = KIND_MEDIA, payload: bytes | None = None) -> Envelope:
        seq = self.seqs[camera]
        self.seqs[camera] += 1
        fragment = payload if payload is not None else os.urandom(64) + seq.to_bytes(4, "big")
        return self.publisher.seal(camera, self.streams[camera], seq, kind, self.clock.wall_ms(), seq * 200_000,
                                   200_000, fragment)

    def receive(self, envelope: Envelope | bytes, t_rx: int | None = None) -> list:
        raw = envelope.data if isinstance(envelope, Envelope) else envelope
        name, fields = parse(raw)
        assert name == "DATA"
        return self.verifier.on_data(fields, raw, self.clock.monotonic_ns() if t_rx is None else t_rx)

    def disclose_due(self, deliver: bool = True) -> list:
        events: list = []
        for chain, i, value in self.publisher.due_disclosures(self.clock.monotonic_ns()):
            if deliver:
                _, fields = parse(self.publisher.disclose_message(chain, i, value))
                events += self.verifier.on_disclose(fields, self.clock.monotonic_ns())
        return events

    def advance(self, ns: int, deliver_disclosures: bool = True) -> list:
        """Advances the clock 1ms at a time, delivering disclosures as the NVR timer would."""
        events: list = []
        target = self.clock.monotonic_ns() + ns
        while self.clock.monotonic_ns() < target:
            self.clock.advance(min(MS, target - self.clock.monotonic_ns()))
            events += self.disclose_due(deliver_disclosures)
        return events

    def start_streams(self) -> list:
        events: list = []
        for camera in self.cameras:
            events += self.receive(self.seal(camera, KIND_INIT, b"init-" + camera))
        return events


def delivered(events: list) -> list[Delivered]:
    return [event for event in events if isinstance(event, Delivered)]
