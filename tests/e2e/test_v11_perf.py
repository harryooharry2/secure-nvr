"""v1.1 Test 12: measured performance of the running demo system at 1/1, 2/2, 4/4 and 8/4.

For each configuration: Start Demo (apply, register, key setup, windows, streaming, TESLA
verification) is timed end to end, then counters are sampled over a fixed window:
NVR ingest per camera (fragments received), Manager delivery per stream (verified fragments
delivered), bitrates, display / authentication latency (p50/p95 reported by the agents),
CPU and RSS of the Supervisor process tree (services, FFmpeg, launcher Chrome) and failures.
Results go to test-results/perf-v11/ (JSON + Markdown). Only measured values are written.
"""

from __future__ import annotations

import json
import statistics
import time

import psutil
import pytest

from conftest import ROOT
from v11 import Control, DashboardApi, all_verified, demo_password, require_demo

pytestmark = [pytest.mark.v11perf]

CONFIGURATIONS = [(1, 1), (2, 2), (4, 4), (8, 4)]
WARMUP_S = 5.0
WINDOW_S = 20.0
SAMPLE_EVERY_S = 2.0
OUT = ROOT / "test-results" / "perf-v11"


def process_tree(paths) -> list[psutil.Process]:
    pid = int((paths.run_dir / "supervisor.pid").read_text().strip())
    root = psutil.Process(pid)
    return [root, *root.children(recursive=True)]


def group_of(process: psutil.Process) -> str:
    name = process.name().lower()
    if "chrome" in name:
        return "chrome"
    if "ffmpeg" in name:
        return "ffmpeg"
    return "services"


class ResourceSampler:
    """CPU and RSS of the Supervisor process tree over a window, rescanning the tree at every sample.

    FFmpeg restarts on every video loop (and on resume/seek), so the tree is read again each time;
    CPU is the sum of per-process CPU-time deltas (a process born inside the window counts from 0).
    """

    def __init__(self, paths) -> None:
        self.paths = paths
        self.started_wall = time.time()
        self.started = time.monotonic()
        self.first: dict[tuple[int, float], float] = {}
        self.last: dict[tuple[int, float], tuple[str, float]] = {}
        self.rss: dict[str, list[float]] = {}
        self.sample()

    def sample(self) -> None:
        totals: dict[str, float] = {}
        for process in process_tree(self.paths):
            try:
                with process.oneshot():
                    key = (process.pid, process.create_time())
                    group = group_of(process)
                    times = process.cpu_times()
                    rss = process.memory_info().rss
            except psutil.Error:
                continue
            cpu = times.user + times.system
            self.first.setdefault(key, 0.0 if key[1] >= self.started_wall else cpu)
            self.last[key] = (group, cpu)
            totals[group] = totals.get(group, 0.0) + rss / 1e6
        for group, value in totals.items():
            self.rss.setdefault(group, []).append(value)

    def result(self) -> dict:
        elapsed = time.monotonic() - self.started
        cpu: dict[str, float] = {}
        processes: dict[str, int] = {}
        for key, (group, value) in self.last.items():
            cpu[group] = cpu.get(group, 0.0) + max(0.0, value - self.first[key])
            processes[group] = processes.get(group, 0) + 1
        return {group: {"cpuPercent": round(cpu.get(group, 0.0) / elapsed * 100, 1),
                        "rssMb": round(statistics.mean(values), 1), "processesSeen": processes.get(group, 0)}
                for group, values in sorted(self.rss.items())}


def percentile_max(values: list[dict | None], key: str) -> float | None:
    numbers = [v[key] for v in values if v and v.get(key) is not None]
    return round(max(numbers), 1) if numbers else None


def measure(control: Control, system, cameras: int, managers: int) -> dict:
    run, seconds = control.start_demo(cameras, managers)
    verified = all_verified(control, cameras, managers, timeout_s=180)
    viewers = [DashboardApi(system, control.settings.port_for("manager", i), "viewer", f"manager_{i:02d}",
                            demo_password(system, f"manager_{i:02d}")) for i in range(1, managers + 1)]
    try:
        time.sleep(WARMUP_S)
        sampler = ResourceSampler(system.paths)
        camera_ids = [c["instanceId"] for c in verified["cameras"]]
        nvr0 = {c["cameraId"]: c for c in control.nvr_status()["channels"]}
        viewer0 = [{c["cameraId"]: c for c in v.get("/v1/viewer/status")["channels"]} for v in viewers]
        managers0 = control.monitor()["managers"]
        failures0, dropped0 = sum(m["failures"] for m in managers0), sum(m["dropped"] for m in managers0)
        started = time.monotonic()
        ingest_bps, delivered_bps = [], []
        while time.monotonic() - started < WINDOW_S:
            totals = control.monitor()["totals"]
            ingest_bps.append(totals["ingestBitrateBps"])
            delivered_bps.append(totals["deliveredBitrateBps"])
            time.sleep(SAMPLE_EVERY_S)
            sampler.sample()
        elapsed = time.monotonic() - started
        resources = sampler.result()
        nvr1 = {c["cameraId"]: c for c in control.nvr_status()["channels"]}
        viewer1 = [{c["cameraId"]: c for c in v.get("/v1/viewer/status")["channels"]} for v in viewers]
        monitor = control.monitor()
    finally:
        for viewer in viewers:
            viewer.close()

    ingest_fps = [(nvr1[c]["received"] - nvr0[c]["received"]) / elapsed for c in camera_ids]
    delivered_fps = [(after[c]["delivered"] - before[c]["delivered"]) / elapsed
                     for before, after in zip(viewer0, viewer1) for c in camera_ids if c in before and c in after]
    channels = [ch for status in viewer1 for ch in status.values()]
    nvr_errors = sum(nvr1[c]["tagFailures"] + nvr1[c]["rejects"] - nvr0[c]["tagFailures"] - nvr0[c]["rejects"]
                     for c in camera_ids)
    return {
        "configuration": f"{cameras}/{managers}",
        "startDemo": {"status": run["status"], "seconds": round(seconds, 1)},
        "streams": {"cameras": cameras, "managers": managers, "verified": monitor["totals"]["activeStreams"],
                    "expected": cameras * managers},
        "ingestFps": {"min": round(min(ingest_fps), 1), "mean": round(statistics.mean(ingest_fps), 1)},
        "deliveredFps": {"min": round(min(delivered_fps), 1), "mean": round(statistics.mean(delivered_fps), 1),
                         "streams": len(delivered_fps)},
        "ingestMbps": round(statistics.mean(ingest_bps) / 1e6, 2),
        "deliveredMbps": round(statistics.mean(delivered_bps) / 1e6, 2),
        "managerDisplayLatencyMs": {"p50": percentile_max([c["latencyMs"] for c in channels], "p50"),
                                    "p95": percentile_max([c["latencyMs"] for c in channels], "p95")},
        "authLatencyMs": {"p50": percentile_max([c["authLatencyMs"] for c in channels], "p50"),
                          "p95": percentile_max([c["authLatencyMs"] for c in channels], "p95")},
        "nvrDisplayLatencyMs": {"p50": percentile_max([nvr1[c]["displayLatencyMs"] for c in camera_ids], "p50"),
                                "p95": percentile_max([nvr1[c]["displayLatencyMs"] for c in camera_ids], "p95")},
        "resources": resources,
        "failures": {"managerVerification": sum(m["failures"] for m in monitor["managers"]) - failures0,
                     "nvrTagOrReject": nvr_errors},
        "managerDropped": sum(m["dropped"] for m in monitor["managers"]) - dropped0,
        "windowSeconds": round(elapsed, 1),
    }


def markdown(results: list[dict]) -> str:
    lines = ["| 구성 | Start Demo | 검증 스트림 | 수집 fps (min/평균) | 전달 fps (min/평균) | 수집 Mbps | 전달 Mbps |"
             " Manager 화면 지연 p50/p95 ms | 인증 지연 p50/p95 ms | NVR 화면 지연 p50/p95 ms |"
             " CPU % (서비스/FFmpeg/Chrome) | RSS MB (서비스/FFmpeg/Chrome) | 검증 실패 (Manager + NVR) | 폐기 |",
             "|" + "---|" * 14]
    for r in results:
        res = r["resources"]

        def pick(group: str, field: str):
            return res.get(group, {}).get(field, "-")
        lines.append(
            f"| {r['configuration']} | {r['startDemo']['seconds']} s ({r['startDemo']['status']}) "
            f"| {r['streams']['verified']}/{r['streams']['expected']} "
            f"| {r['ingestFps']['min']} / {r['ingestFps']['mean']} | {r['deliveredFps']['min']} / {r['deliveredFps']['mean']} "
            f"| {r['ingestMbps']} | {r['deliveredMbps']} "
            f"| {r['managerDisplayLatencyMs']['p50']} / {r['managerDisplayLatencyMs']['p95']} "
            f"| {r['authLatencyMs']['p50']} / {r['authLatencyMs']['p95']} "
            f"| {r['nvrDisplayLatencyMs']['p50']} / {r['nvrDisplayLatencyMs']['p95']} "
            f"| {pick('services', 'cpuPercent')} / {pick('ffmpeg', 'cpuPercent')} / {pick('chrome', 'cpuPercent')} "
            f"| {pick('services', 'rssMb')} / {pick('ffmpeg', 'rssMb')} / {pick('chrome', 'rssMb')} "
            f"| {r['failures']['managerVerification']} + {r['failures']['nvrTagOrReject']} | {r['managerDropped']} |")
    return "\n".join(lines) + "\n"


def test_12_performance(system):
    control = require_demo(system)
    results = []
    try:
        for cameras, managers in CONFIGURATIONS:
            result = measure(control, system, cameras, managers)
            results.append(result)
            OUT.mkdir(parents=True, exist_ok=True)
            (OUT / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
            (OUT / "results.md").write_text(markdown(results))
            print(json.dumps(result, ensure_ascii=False))
    finally:
        control.start_demo(control.settings.default_cameras, control.settings.default_managers)
        control.close()
    for result in results:
        assert result["streams"]["verified"] == result["streams"]["expected"], result
        assert result["failures"] == {"managerVerification": 0, "nvrTagOrReject": 0}, result
