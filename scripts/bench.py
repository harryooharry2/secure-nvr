#!/usr/bin/env python3
"""Secure NVR performance measurement (`make bench`) on this Mac, using the production protocol code.

1. Encrypt / decrypt / authenticate per fragment:
   P2 Camera seal (AES-256-GCM, K_up) and NVR open (CBOR parse + header checks + GCM open),
   P4 NVR seal (HMAC-SHA256 tau under Kmac_i + AES-256-GCM under K_view) and Manager verification
   (buffering, TESLA disclosure check, HMAC, GCM open), hash chain generation and chain-step checks.
2. TESLA authentication delay in real time (in-process, no network): delta=50 ms with d=2 (operational)
   and d=3 (PRD comparison) under the same load.
3. Live transfer on the running system (`make dev`): per-fragment capture -> NVR-verified and
   capture -> Manager-verified latency read from the dashboards' live sockets over the TLS-verified
   gateway, plus the browser display latency the dashboards report.

Results: test-results/bench/bench-<timestamp>.json (raw samples) and .md (summary).
Sections that cannot run are recorded as not run, never as passed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import ssl
import struct
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "protocol"))

import aiohttp  # noqa: E402
import cryptography  # noqa: E402
from cryptography.hazmat.backends.openssl import backend as openssl_backend  # noqa: E402

from nvrproto.aead import NONCE_PREFIX_UP, SealingKey, random_key  # noqa: E402
from nvrproto.clock import FakeClock, SystemClock  # noqa: E402
from nvrproto.config import Paths, SystemConfig  # noqa: E402
from nvrproto.envelope import KIND_INIT, KIND_MEDIA, UpHeader, parse, seal_up  # noqa: E402
from nvrproto.ids import new_uuid  # noqa: E402
from nvrproto.ingest import IngestStream  # noqa: E402
from nvrproto.publisher import PublisherCore  # noqa: E402
from nvrproto.tesla import MAX_RECOVERY_GAP, ChainHasher, HashChain, TeslaParams  # noqa: E402
from nvrproto.verifier import Delivered, Rejected, ViewVerifier  # noqa: E402

OUT_DIR = ROOT / "test-results" / "bench"
FRAGMENT_MS = 200
MEDIA_BYTES = 37_500  # 1.5 Mbps x 200 ms fragment
SIZES = (("init 1 KiB", 1024), ("media 37.5 KB (1.5 Mbps x 200 ms)", MEDIA_BYTES), ("media 256 KiB", 256 * 1024))
CHANNELS = 3


# ---------------------------------------------------------------------- statistics

def summary(values: list[float]) -> dict:
    if not values:
        return {"count": 0}
    ordered = sorted(values)

    def pick(q: float) -> float:
        return ordered[min(len(ordered) - 1, int(q * len(ordered)))]

    return {"count": len(ordered), "min": ordered[0], "p50": pick(0.50), "p95": pick(0.95), "p99": pick(0.99),
            "max": ordered[-1], "mean": sum(ordered) / len(ordered)}


def timed(operation: Callable[[int], None], count: int, warmup: int = 20) -> list[float]:
    """Microseconds per call of `operation(index)`."""
    for index in range(warmup):
        operation(index)
    samples = []
    for index in range(warmup, warmup + count):
        started = time.perf_counter_ns()
        operation(index)
        samples.append((time.perf_counter_ns() - started) / 1000)
    return samples


def throughput(us: dict, size: int) -> dict:
    return {**us, "opsPerSec": 1e6 / us["p50"], "MBps": size / us["p50"]}


# ---------------------------------------------------------------------- 1. per-fragment crypto

def bench_p2(count: int) -> list[dict]:
    """Camera seal and NVR open of P2 upload fragments (fresh stream and key per size)."""
    rows = []
    clock = SystemClock()
    for label, size in SIZES:
        S, C, stream_id, u = new_uuid(), new_uuid(), new_uuid(), new_uuid()
        secret = random_key()
        key = SealingKey(secret, NONCE_PREFIX_UP, time.monotonic_ns())
        payload = os.urandom(size)
        sealed: list[bytes] = []

        def seal(index: int) -> None:
            kind = KIND_INIT if index == 0 else KIND_MEDIA
            header = UpHeader(S, C, stream_id, u, index, kind, clock.wall_ms(), index * 200_000, 200_000)
            sealed.append(seal_up(key, header, payload))

        seal_us = summary(timed(seal, count, warmup=1))
        stream = IngestStream(S, C, stream_id, clock)
        stream.offer_key(u, secret)
        stream.activate_key(u)

        def open_(index: int) -> None:
            name, fields = parse(sealed[index])
            assert name == "UP"
            assert len(stream.verify(fields).fragment) == size

        open_us = summary(timed(open_, len(sealed) - 1, warmup=1))
        rows.append({"size": label, "bytes": size, "cameraSealUs": throughput(seal_us, size),
                     "nvrOpenUs": throughput(open_us, size)})
    return rows


def bench_p4(intervals: int) -> list[dict]:
    """NVR seal (tau + GCM) and Manager verification on a virtual clock, one fragment per channel and interval."""
    rows = []
    for label, size in SIZES:
        clock = FakeClock()
        params = TeslaParams()
        S, M = new_uuid(), new_uuid()
        publisher = PublisherCore(S, params, clock, g=1)
        publisher.install_chain(HashChain.generate(S, params), clock.monotonic_ns())
        verifier = ViewVerifier(S, M, params, clock)
        r = os.urandom(32)
        _, boot = parse(publisher.boot(M, r, 1))
        candidate = verifier.check_boot(boot, r, 1)
        assert verifier.verify_boot_chain(candidate)
        verifier.install_boot(candidate)
        cameras = [new_uuid() for _ in range(CHANNELS)]
        streams = {camera: new_uuid() for camera in cameras}
        verifier.set_channels([[camera, streams[camera]] for camera in cameras])
        payload = os.urandom(size)
        seal_us: list[float] = []
        receive_us: list[float] = []
        verify_us: list[float] = []
        delivered = 0
        for interval in range(intervals):
            clock.advance(params.delta_ns)
            for camera in cameras:
                kind = KIND_INIT if interval == 0 else KIND_MEDIA
                started = time.perf_counter_ns()
                envelope = publisher.seal(camera, streams[camera], interval, kind, clock.wall_ms(),
                                          interval * 200_000, 200_000, payload)
                seal_us.append((time.perf_counter_ns() - started) / 1000)
                _, fields = parse(envelope.data)
                started = time.perf_counter_ns()
                events = verifier.on_data(fields, envelope.data, clock.monotonic_ns())
                receive_us.append((time.perf_counter_ns() - started) / 1000)
                assert not [e for e in events if isinstance(e, Rejected)], events
            for chain, i, value in publisher.due_disclosures(clock.monotonic_ns()):
                _, fields = parse(publisher.disclose_message(chain, i, value))
                started = time.perf_counter_ns()
                events = verifier.on_disclose(fields, clock.monotonic_ns())
                elapsed = (time.perf_counter_ns() - started) / 1000
                released = [e for e in events if isinstance(e, Delivered)]
                assert not [e for e in events if isinstance(e, Rejected)], events
                if released:
                    verify_us.append(elapsed / len(released))
                    delivered += len(released)
        assert delivered >= (intervals - params.d - 1) * CHANNELS
        rows.append({"size": label, "bytes": size, "fragments": delivered,
                     "nvrSealUs": throughput(summary(seal_us), size),
                     "managerReceiveUs": summary(receive_us),
                     "managerVerifyUs": throughput(summary(verify_us), size)})
    return rows


def bench_chain() -> dict:
    params = TeslaParams()
    generate_ms = [timed_once(lambda: HashChain.generate(new_uuid(), params)) for _ in range(5)]
    hasher = ChainHasher(new_uuid(), new_uuid())
    seed = os.urandom(32)
    return {"L": params.L, "generateMs": summary(generate_ms),
            "stepUs": summary(timed(lambda _: hasher.step(seed), 5000)),
            f"recover{MAX_RECOVERY_GAP}Us": summary(timed(lambda _: hasher.iterate(seed, MAX_RECOVERY_GAP), 500)),
            "bootAnchorFullLMs": summary([timed_once(lambda: hasher.iterate(seed, params.L)) for _ in range(5)])}


def timed_once(operation: Callable[[], object]) -> float:
    started = time.perf_counter_ns()
    operation()
    return (time.perf_counter_ns() - started) / 1e6


# ---------------------------------------------------------------------- 2. TESLA delay in real time

async def tesla_realtime(d: int, seconds: float) -> dict:
    """3 channels x 5 fragments/s x 37.5 KB through the real publisher/verifier with the system clock."""
    clock = SystemClock()
    params = TeslaParams(d=d)
    S, M = new_uuid(), new_uuid()
    publisher = PublisherCore(S, params, clock, g=1)
    publisher.install_chain(HashChain.generate(S, params), clock.monotonic_ns())
    verifier = ViewVerifier(S, M, params, clock)
    r = os.urandom(32)
    _, boot = parse(publisher.boot(M, r, 1))
    candidate = verifier.check_boot(boot, r, 1)
    assert verifier.verify_boot_chain(candidate)
    verifier.install_boot(candidate)
    cameras = [new_uuid() for _ in range(CHANNELS)]
    streams = {camera: new_uuid() for camera in cameras}
    verifier.set_channels([[camera, streams[camera]] for camera in cameras])
    waits: list[float] = []
    after_rx: list[float] = []
    late: list[float] = []
    rejected: list[str] = []
    sent = 0
    deadline = time.monotonic() + seconds

    def handle(events: list) -> None:
        for event in events:
            if isinstance(event, Delivered):
                waits.append((event.verified_ns - event.send_ns) / 1e6)
                after_rx.append((event.verified_ns - event.t_rx) / 1e6)
            elif isinstance(event, Rejected):
                rejected.append(event.stage.value)

    async def camera(camera_id: bytes, offset_s: float) -> None:
        nonlocal sent
        await asyncio.sleep(offset_s)
        seq = 0
        next_at = time.monotonic()
        while time.monotonic() < deadline:
            envelope = publisher.seal(camera_id, streams[camera_id], seq, KIND_INIT if seq == 0 else KIND_MEDIA,
                                      clock.wall_ms(), seq * 200_000, 200_000, os.urandom(MEDIA_BYTES))
            _, fields = parse(envelope.data)
            handle(verifier.on_data(fields, envelope.data, clock.monotonic_ns()))
            sent += 1
            seq += 1
            next_at += FRAGMENT_MS / 1000
            await asyncio.sleep(max(0.0, next_at - time.monotonic()))

    async def discloser() -> None:
        while time.monotonic() < deadline + (d + 1) * params.delta_ns / 1e9:
            due = publisher.next_disclosure_ns()
            now = clock.monotonic_ns()
            if due is not None and due > now:
                await asyncio.sleep((due - now) / 1e9)
            now = clock.monotonic_ns()
            for chain, i, value in publisher.due_disclosures(now):
                late.append((now - chain.schedule.disclosure_time(i)) / 1e6)
                _, fields = parse(publisher.disclose_message(chain, i, value))
                handle(verifier.on_disclose(fields, clock.monotonic_ns()))

    await asyncio.gather(discloser(), *(camera(c, index * 0.067) for index, c in enumerate(cameras)))
    return {"deltaMs": params.delta_ns / 1e6, "d": d, "seconds": seconds, "sent": sent, "verified": len(waits),
            "rejected": rejected, "expectedWaitMs": [(d - 1) * params.delta_ns / 1e6, d * params.delta_ns / 1e6],
            "authWaitMs": summary(waits), "afterReceiveMs": summary(after_rx), "disclosureLateMs": summary(late)}


# ---------------------------------------------------------------------- 3. live system

def credentials(paths: Paths) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in (paths.secrets_dir / "credentials.txt").read_text().splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            found[parts[1]] = parts[2]
    return found


class LiveClient:
    def __init__(self, base: str, tls: ssl.SSLContext) -> None:
        self.base = base
        self.tls = tls
        self.http = aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True), headers={"Origin": base})

    async def login(self, slot: str, username: str, password: str) -> None:
        async with self.http.post(f"{self.base}/v1/auth/login", ssl=self.tls,
                                  json={"slot": slot, "username": username, "password": password}) as response:
            response.raise_for_status()

    async def get(self, path: str) -> dict:
        async with self.http.get(f"{self.base}{path}", ssl=self.tls) as response:
            response.raise_for_status()
            return await response.json()

    async def frames(self, camera_id: str, view: str, seconds: float) -> list[dict]:
        """Media frame headers received for `seconds` (init frames are skipped)."""
        url = f"{self.base.replace('https', 'wss', 1)}/v1/ui/live/{camera_id}?view={view}"
        headers: list[dict] = []
        deadline = time.monotonic() + seconds
        async with self.http.ws_connect(url, ssl=self.tls, max_msg_size=32 * 1024 * 1024) as ws:
            while (remaining := deadline - time.monotonic()) > 0:
                try:
                    message = await ws.receive(timeout=remaining)
                except asyncio.TimeoutError:
                    break
                if message.type != aiohttp.WSMsgType.BINARY:
                    if message.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                        break
                    continue
                length = struct.unpack(">I", message.data[:4])[0]
                header = json.loads(message.data[4:4 + length])
                if header["kind"] == "media":
                    header["receivedMs"] = int(time.time() * 1000)
                    headers.append(header)
        return headers

    async def close(self) -> None:
        await self.http.close()


def frame_stats(headers: list[dict]) -> dict:
    result = {"fragments": len(headers),
              "captureToVerifiedMs": summary([h["verifiedMs"] - h["captureMs"] for h in headers]),
              "captureToSocketMs": summary([h["receivedMs"] - h["captureMs"] for h in headers])}
    if headers and "authMs" in headers[0]:
        result["managerAuthMs"] = summary([h["authMs"] for h in headers])
    return result


async def live_transfer(seconds: float) -> dict:
    paths = Paths.default()
    if not paths.config_file.exists():
        return {"status": "NOT_RUN", "reason": "system not initialised (make setup)"}
    config = SystemConfig.load(paths)
    tls = ssl.create_default_context(cafile=str(paths.ca_cert))
    base = f"https://127.0.0.1:{config.ui_port}"
    secrets = credentials(paths)
    clients: list[LiveClient] = []
    try:
        nvr = LiveClient(base, tls)
        clients.append(nvr)
        try:
            await nvr.get("/v1/ui/config")
        except aiohttp.ClientError:
            return {"status": "NOT_RUN", "reason": "system is not running (make dev)"}
        await nvr.login("nvr", "nvrop", secrets["nvrop"])
        status = await nvr.get("/v1/nvr/status")
        cameras = [c["cameraId"] for c in status["channels"] if c.get("online")]
        if not cameras:
            return {"status": "NOT_RUN", "reason": "no camera is streaming to the NVR"}
        await nvr.login("lab", "lab", secrets["lab"])
        topology = await nvr.get("/v1/lab/topology")
        jobs = {f"nvr/{camera}": nvr.frames(camera, "nvr", seconds) for camera in cameras}
        viewers = {}
        for manager in topology["managers"]:
            username = manager.get("viewerUsername")
            if not username or username not in secrets:
                continue
            client = LiveClient(base, tls)
            clients.append(client)
            await client.login("viewer", username, secrets[username])
            viewer = await client.get("/v1/viewer/status")
            viewers[manager["id"]] = viewer
            if viewer.get("connection") != "READY":
                continue
            for channel in viewer["channels"]:
                jobs[f"manager-{manager['id'][:8]}/{channel['cameraId']}"] = \
                    client.frames(channel["cameraId"], "manager", seconds)
        results = dict(zip(jobs, await asyncio.gather(*jobs.values())))
        nvr_after = await nvr.get("/v1/nvr/status")
        display = {c["cameraId"]: c.get("displayLatencyMs") for c in nvr_after["channels"]}
        managers = {}
        for manager_id, client in zip(viewers, clients[1:]):
            after = await client.get("/v1/viewer/status")
            managers[manager_id] = {"connection": after.get("connection"),
                                    "channels": {c["cameraId"]: {"displayLatencyMs": c.get("latencyMs"),
                                                                 "authLatencyMs": c.get("authLatencyMs"),
                                                                 "fps": c.get("fps"), "bitrateBps": c.get("bitrateBps"),
                                                                 "failures": c.get("failures")}
                                                 for c in after["channels"]}}
        return {"status": "RUN", "seconds": seconds,
                "sockets": {name: frame_stats(headers) for name, headers in results.items()},
                "nvrChannels": {c["cameraId"]: {"fps": c.get("fps"), "bitrateBps": c.get("bitrateBps"),
                                                "tagFailures": c.get("tagFailures"), "rejects": c.get("rejects"),
                                                "displayLatencyMs": display.get(c["cameraId"])}
                                for c in nvr_after["channels"]},
                "managers": managers}
    finally:
        for client in clients:
            await client.close()


# ---------------------------------------------------------------------- report

def environment() -> dict:
    def sysctl(name: str) -> str:
        try:
            return subprocess.run(["sysctl", "-n", name], capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return "-"

    return {"macOS": platform.mac_ver()[0], "machine": platform.machine(), "cpu": sysctl("machdep.cpu.brand_string"),
            "cores": sysctl("hw.ncpu"), "memoryGiB": round(int(sysctl("hw.memsize") or 0) / 2**30, 1),
            "python": platform.python_version(), "cryptography": cryptography.__version__,
            "openssl": openssl_backend.openssl_version_text()}


def fmt(stats: dict | None, key: str = "p50") -> str:
    if not stats or not stats.get("count"):
        return "-"
    return f"{stats[key]:.2f}"


def markdown(report: dict) -> str:
    env = report["environment"]
    lines = [f"# Secure NVR 성능 측정 ({report['startedAt']})", "",
             f"환경: macOS {env['macOS']} {env['machine']}, {env['cpu']}, {env['cores']} cores, {env['memoryGiB']} GiB, "
             f"Python {env['python']}, cryptography {env['cryptography']} ({env['openssl']})", "",
             "## 1. 조각당 암호화·복호화·인증 (µs, p50 / p95)", "",
             "| 크기 | Camera 봉인 P2 | NVR 열기 P2 | NVR 봉인 P4 (τ+GCM) | Manager 수신 | Manager 인증+복호 | 인증+복호 MB/s |",
             "|---|---|---|---|---|---|---|"]
    for p2, p4 in zip(report["p2"], report["p4"]):
        lines.append(f"| {p2['size']} | {fmt(p2['cameraSealUs'])} / {fmt(p2['cameraSealUs'], 'p95')} "
                     f"| {fmt(p2['nvrOpenUs'])} / {fmt(p2['nvrOpenUs'], 'p95')} "
                     f"| {fmt(p4['nvrSealUs'])} / {fmt(p4['nvrSealUs'], 'p95')} "
                     f"| {fmt(p4['managerReceiveUs'])} / {fmt(p4['managerReceiveUs'], 'p95')} "
                     f"| {fmt(p4['managerVerifyUs'])} / {fmt(p4['managerVerifyUs'], 'p95')} "
                     f"| {p4['managerVerifyUs']['MBps']:.0f} |")
    chain = report["chain"]
    lines += ["", f"해시 체인: L={chain['L']} 생성 p50 {fmt(chain['generateMs'])} ms, 1단계 {fmt(chain['stepUs'])} µs, "
              f"공개 유실 복구 {MAX_RECOVERY_GAP}단계 {fmt(chain[f'recover{MAX_RECOVERY_GAP}Us'])} µs, "
              f"BOOT 기준점 전체 L단계 {fmt(chain['bootAnchorFullLMs'])} ms", "",
              "## 2. TESLA 인증 대기 (실시간, 프로세스 내, 3채널 × 5조각/s × 37.5 KB)", "",
              "| Δ·d | 송신 | 인증 | 거부 | 이론 범위 ms | 대기 p50 / p95 / p99 / 최대 ms | 공개 지연 p95 ms |",
              "|---|---|---|---|---|---|---|"]
    for run in report["tesla"]:
        wait = run["authWaitMs"]
        lines.append(f"| {run['deltaMs']:.0f} ms · {run['d']} | {run['sent']} | {run['verified']} | {len(run['rejected'])} "
                     f"| {run['expectedWaitMs'][0]:.0f}–{run['expectedWaitMs'][1]:.0f} "
                     f"| {fmt(wait)} / {fmt(wait, 'p95')} / {fmt(wait, 'p99')} / {fmt(wait, 'max')} "
                     f"| {fmt(run['disclosureLateMs'], 'p95')} |")
    live = report["live"]
    lines += ["", "## 3. 실제 시스템 전송 (게이트웨이 TLS 검증, 대시보드 라이브 소켓)", ""]
    if live["status"] != "RUN":
        lines.append(f"미실행: {live['reason']}")
    else:
        lines += [f"측정 {live['seconds']:.0f}초. 캡처 시각 = 조각 첫 프레임의 Camera 캡처 시각(200 ms 조각 누적 포함).", "",
                  "| 소켓 | 조각 | 캡처→검증 p50 / p95 ms | 캡처→소켓 수신 p50 / p95 ms | Manager 인증 대기 p50 / p95 ms |",
                  "|---|---|---|---|---|"]
        for name, stats in live["sockets"].items():
            verified, received = stats["captureToVerifiedMs"], stats["captureToSocketMs"]
            auth = stats.get("managerAuthMs")
            lines.append(f"| {name[:17]}…{name[-8:]} | {stats['fragments']} | {fmt(verified)} / {fmt(verified, 'p95')} "
                         f"| {fmt(received)} / {fmt(received, 'p95')} | {fmt(auth)} / {fmt(auth, 'p95')} |")
    return "\n".join(lines) + "\n"


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=400, help="fragments per size for P2/P4 (default 400)")
    parser.add_argument("--realtime-seconds", type=float, default=10.0, help="TESLA real-time run per d (default 10)")
    parser.add_argument("--live-seconds", type=float, default=10.0, help="live socket sampling (default 10)")
    parser.add_argument("--skip-live", action="store_true", help="do not sample the running system")
    args = parser.parse_args()

    started = datetime.now().astimezone()
    report: dict = {"startedAt": started.isoformat(timespec="seconds"), "environment": environment()}
    print("1/3 조각당 암호화·복호화·인증 …", flush=True)
    report["p2"] = bench_p2(args.count)
    report["p4"] = bench_p4(args.count)
    report["chain"] = bench_chain()
    print("2/3 TESLA 인증 대기 (d=2, d=3 실시간) …", flush=True)
    report["tesla"] = [await tesla_realtime(d, args.realtime_seconds) for d in (2, 3)]
    if args.skip_live:
        report["live"] = {"status": "NOT_RUN", "reason": "--skip-live"}
    else:
        print("3/3 실제 시스템 전송 …", flush=True)
        report["live"] = await live_transfer(args.live_seconds)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stem = OUT_DIR / f"bench-{started.strftime('%Y%m%d-%H%M%S')}"
    stem.with_suffix(".json").write_text(json.dumps(report, indent=1, ensure_ascii=False))
    text = markdown(report)
    stem.with_suffix(".md").write_text(text)
    print(text)
    print(f"원시 데이터: {stem.with_suffix('.json').relative_to(ROOT)}")


if __name__ == "__main__":
    asyncio.run(main())
