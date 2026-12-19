"""AT-12 / AT-18: normal video on three dashboards - NVR and two Managers, 9 tiles - for SOAK_SECONDS (default 600)
after SOAK_WARMUP_SECONDS (default 60, PRD 7) of warm-up.

Per tile (browser): display latency = presentation wall clock - camera capture time (p50/p95/p99) and display rate
= presented / received frames. Per live socket: capture->verified, NVR send->Manager authenticated, sequence gaps
(lost fragments). NVR/Manager drop counters, CPU and RSS of every process, and the crypto call counters of every
process before and after (per-video signatures must stay at 0). Writes test-results/soak/soak-<timestamp>.{json,md}.
`open_screens`, `measure`, `failures_of` and `write_report` are reused by the YouTube run (AT-23, test_capture.py).
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import time
from pathlib import Path

import psutil
import pytest
from playwright.sync_api import expect

from conftest import ROOT, Gateway, LiveRecorder, ensure_streaming, ensure_viewer_ready
from test_dashboards import LONG, VIDEO_TIMEOUT, field, login, open_page

pytestmark = pytest.mark.soak

SOAK_SECONDS = int(os.environ.get("SOAK_SECONDS", "600"))
WARMUP_S = int(os.environ.get("SOAK_WARMUP_SECONDS", "60"))
SAMPLE_EVERY_S = 10
OUT = ROOT / "test-results" / "soak"
LATENCY_P95_MAX_MS = 1000
DISPLAY_RATE_MIN = 0.99
SEND_AUTH_P95_MAX_MS = 150

ATTACH = """scope => {
  window.__soak = {};
  for (const tile of document.querySelectorAll(scope + ' .tile')) {
    const samples = window.__soak[tile.dataset.camera] = [];
    tile.querySelector('video').addEventListener('framelatency', (event) => samples.push(event.detail));
  }
}"""
COUNTERS = """scope => Object.fromEntries([...document.querySelectorAll(scope + ' .tile')].map((tile) => [
  tile.dataset.camera,
  {presented: Number(tile.dataset.framesPresented), received: Number(tile.dataset.framesReceived)}]))"""


def percentiles(values: list[float]) -> dict:
    if not values:
        return {"count": 0, "p50": None, "p95": None, "p99": None, "max": None}
    ordered = sorted(values)

    def at(p: float) -> float:
        return round(ordered[min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1)))], 1)

    return {"count": len(ordered), "p50": at(50), "p95": at(95), "p99": at(99), "max": round(ordered[-1], 1)}


def lost_fragments(frames: list[dict]) -> int:
    """Missing media sequence numbers inside each stream (between the first and last fragment seen)."""
    lost, last = 0, {}
    for frame in frames:
        if frame["kind"] != "media":
            continue
        previous = last.get(frame["streamId"])
        if previous is not None and frame["seq"] > previous + 1:
            lost += frame["seq"] - previous - 1
        last[frame["streamId"]] = frame["seq"]
    return lost


def crypto_snapshot(api: Gateway, viewer_apis: dict[str, Gateway]) -> dict[str, dict]:
    snapshot = {"nvr": api.get("/v1/nvr/status")["crypto"], "security": api.get("/v1/security/overview")["crypto"]}
    for entry in api.get("/v1/cameras"):
        snapshot[f"camera-{entry['index']}"] = entry["agent"]["crypto"]
    for username, client in viewer_apis.items():
        snapshot[username] = client.get("/v1/viewer/status")["crypto"]
    return snapshot


def counters(api: Gateway, viewer_apis: dict[str, Gateway]) -> dict:
    nvr = {c["cameraId"]: c for c in api.get("/v1/nvr/status")["channels"]}
    managers = {u: {c["cameraId"]: c for c in client.get("/v1/viewer/status")["channels"]}
                for u, client in viewer_apis.items()}
    return {"nvr": {cid: {k: c[k] for k in ("received", "dropped", "tagFailures", "rejects")} for cid, c in nvr.items()},
            "managers": {u: {cid: {"delivered": c["delivered"], "queueDropped": c["queueDropped"],
                                   "failures": sum(c["failures"].values())} for cid, c in chans.items()}
                         for u, chans in managers.items()}}


def delta(after: dict, before: dict) -> dict:
    if isinstance(after, dict):
        return {k: delta(v, before.get(k, 0 if not isinstance(v, dict) else {})) for k, v in after.items()}
    return after - before


def command_output(*args: str) -> str:
    return subprocess.run(args, capture_output=True, text=True, check=False).stdout.strip()


def thermal_state() -> list[str]:
    """`pmset -g therm` lines; on Apple Silicon "No ... recorded" means no thermal or performance throttling."""
    return [line.strip() for line in command_output("pmset", "-g", "therm").splitlines() if line.strip()]


def processes(system) -> dict[str, psutil.Process]:
    registry = json.loads((system.paths.run_dir / "children.json").read_text())
    found = {"supervisor": psutil.Process(registry["supervisor"])}
    for name, pid in registry["children"].items():
        found[name] = psutil.Process(pid)
    return found


def open_screens(browser, system, viewers: list[str]) -> tuple[list, dict]:
    """NVR dashboard plus one Manager dashboard per viewer (on two origins), each on the 9-tile layout."""
    contexts, screens = [], {}
    context, page = open_page(browser, system.base, "/nvr")
    contexts.append(context)
    login(page, "nvrop", system.password("nvrop"))
    page.get_by_role("button", name="9분할").click()
    screens["nvr"] = (page, "main")
    for username, base in zip(viewers, (system.base, system.alt_base)):
        context, page = open_page(browser, base, "/manager")
        contexts.append(context)
        viewer = page.locator("section.viewer")
        login(viewer, username, system.password(username))
        expect(field(viewer, "연결 상태").get_by_text("READY")).to_be_visible(timeout=LONG)
        viewer.get_by_role("button", name="9분할").click()
        screens[username] = (page, "section.viewer")
    return contexts, screens


def measure(system, browser, cameras: list[dict], viewers: list[str], screens: dict, seconds: float,
            warmup_s: float, title: str = "Soak", browser_mode: str = "headless") -> dict:
    """Waits until every tile plays, warms up, then records `seconds` of tiles, live sockets, counters, crypto
    calls and process usage. Returns the report rendered by `markdown`."""
    api = Gateway(system)
    for slot, username in (("camera", "camop"), ("nvr", "nvrop"), ("security", "secadmin")):
        api.login(slot, username)
    viewer_apis = {}
    try:
        for username in viewers:
            viewer_apis[username] = Gateway(system)
            viewer_apis[username].login("viewer", username)
        for page, scope in screens.values():
            expect(page.locator(f'{scope} .tile[data-feed-state="playing"]')).to_have_count(
                len(cameras), timeout=VIDEO_TIMEOUT)
        time.sleep(warmup_s)
        thermal_before = thermal_state()

        recorder = LiveRecorder(system)
        for entry in cameras:
            recorder.add(f"nvr/{entry['index']}", "nvrop", entry["id"], "nvr")
            for username in viewers:
                recorder.add(f"{username}/{entry['index']}", username, entry["id"], "manager")
        procs = processes(system)
        for proc in procs.values():
            proc.cpu_percent(None)
        usage = {name: {"cpu": [], "rss": []} for name in procs}
        with recorder:
            for page, scope in screens.values():
                page.evaluate(ATTACH, scope)
            tiles_before = {name: page.evaluate(COUNTERS, scope) for name, (page, scope) in screens.items()}
            crypto_before = crypto_snapshot(api, viewer_apis)
            counters_before = counters(api, viewer_apis)
            began = time.monotonic()
            while (elapsed := time.monotonic() - began) < seconds:
                time.sleep(min(SAMPLE_EVERY_S, seconds - elapsed))
                for name, proc in procs.items():
                    try:
                        usage[name]["cpu"].append(proc.cpu_percent(None))
                        usage[name]["rss"].append(proc.memory_info().rss)
                    except psutil.Error:
                        usage[name]["cpu"].append(None)
            duration = time.monotonic() - began
            tiles_after = {name: page.evaluate(COUNTERS, scope) for name, (page, scope) in screens.items()}
            latencies = {name: page.evaluate("() => window.__soak") for name, (page, _) in screens.items()}
            crypto_after = crypto_snapshot(api, viewer_apis)
            counters_after = counters(api, viewer_apis)
            restarts = {name: proc.pid for name, proc in processes(system).items()}
        thermal_after = thermal_state()
    finally:
        api.close()
        for client in viewer_apis.values():
            client.close()

    index_of = {c["id"]: c["index"] for c in cameras}
    tiles = {}
    for screen in screens:
        for camera_id, after in tiles_after[screen].items():
            before = tiles_before[screen].get(camera_id, {"presented": 0, "received": 0})
            received = after["received"] - before["received"]
            presented = after["presented"] - before["presented"]
            tiles[f"{screen}/{index_of.get(camera_id, camera_id[:8])}"] = {
                "displayLatencyMs": percentiles(latencies[screen].get(camera_id, [])),
                "framesReceived": received, "framesPresented": presented,
                "displayRate": round(min(1.0, presented / received), 4) if received else None}
    sockets = {}
    for feed in recorder.feeds:
        media = feed.media()
        entry = {"fragments": len(media), "lost": lost_fragments(feed.frames),
                 "captureToVerifiedMs": percentiles([f["verifiedMs"] - f["captureMs"] for f in media])}
        if feed.view == "manager":
            entry["sendToAuthMs"] = percentiles([f["sendAuthMs"] for f in media])
            entry["receiveToAuthMs"] = percentiles([f["authMs"] for f in media])
        sockets[feed.name] = entry
    crypto = {name: delta(crypto_after[name], crypto_before.get(name, {})) for name in crypto_after}
    return {
        "title": title,
        "startedAt": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - duration)),
        "durationS": round(duration, 1),
        "warmupS": warmup_s,
        "environment": {"model": command_output("sysctl", "-n", "hw.model"),
                        "cpu": command_output("sysctl", "-n", "machdep.cpu.brand_string"),
                        "machine": platform.machine(), "macOS": platform.mac_ver()[0],
                        "cpuCount": psutil.cpu_count(), "memoryBytes": psutil.virtual_memory().total,
                        "browser": f"{browser.browser_type.name} {browser.version}", "browserMode": browser_mode,
                        "thermalBefore": thermal_before, "thermalAfter": thermal_after},
        "cameras": len(cameras),
        "inputs": {str(c["index"]): c["source"]["type"] for c in cameras},
        "screens": list(screens), "tiles": tiles, "sockets": sockets,
        "counters": delta(counters_after, counters_before), "crypto": crypto,
        "processes": {name: {"cpuAvg": round(sum(v for v in u["cpu"] if v is not None) / max(1, len(u["cpu"])), 1),
                             "cpuMax": max((v for v in u["cpu"] if v is not None), default=None),
                             "rssMaxBytes": max(u["rss"], default=None),
                             "rssGrowthBytes": (u["rss"][-1] - u["rss"][0]) if len(u["rss"]) > 1 else None,
                             "restarted": restarts.get(name) != procs[name].pid}
                      for name, u in usage.items()},
        "criteria": {"latencyP95MaxMs": LATENCY_P95_MAX_MS, "displayRateMin": DISPLAY_RATE_MIN,
                     "sendToAuthP95MaxMs": SEND_AUTH_P95_MAX_MS},
    }


def failures_of(report: dict) -> list[str]:
    """AT-12 criteria per tile and per Manager socket, and AT-18: no per-video signature anywhere."""
    failures = []
    for name, tile in report["tiles"].items():
        p95 = tile["displayLatencyMs"]["p95"]
        if p95 is None or p95 > LATENCY_P95_MAX_MS:
            failures.append(f"{name}: display latency p95 {p95} ms")
        if tile["displayRate"] is None or tile["displayRate"] < DISPLAY_RATE_MIN:
            failures.append(f"{name}: display rate {tile['displayRate']}")
    for name, entry in report["sockets"].items():
        if "sendToAuthMs" in entry and (entry["sendToAuthMs"]["p95"] or 1e9) > SEND_AUTH_P95_MAX_MS:
            failures.append(f"{name}: send->auth p95 {entry['sendToAuthMs']['p95']} ms")
    for name, calls in report["crypto"].items():
        if calls.get("signatureSign") or calls.get("signatureVerify"):
            failures.append(f"{name}: signatures during video {calls}")
    return failures


def write_report(report: dict, prefix: str) -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (OUT / f"{prefix}-{stamp}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    path = OUT / f"{prefix}-{stamp}.md"
    path.write_text(markdown(report))
    return path


def test_soak_nine_tiles(system, browser):
    cameras = sorted(ensure_streaming(system), key=lambda c: c["index"])
    lab = Gateway(system)
    lab.login("lab", "lab")
    managers = sorted(lab.get("/v1/lab/topology")["managers"], key=lambda m: m["index"])[:2]
    lab.close()
    viewers = [m["viewerUsername"] for m in managers]
    for username in viewers:
        ensure_viewer_ready(system, username)
    contexts, screens = open_screens(browser, system, viewers)
    try:
        report = measure(system, browser, cameras, viewers, screens, SOAK_SECONDS, WARMUP_S)
    finally:
        for context in contexts:
            context.close()
    write_report(report, "soak")
    failures = failures_of(report)
    assert not failures, failures


def markdown(report: dict) -> str:
    def ms(stats: dict, key: str) -> str:
        return "-" if stats.get(key) is None else f"{stats[key]:.0f}"

    env = report["environment"]
    inputs = ", ".join(f"Camera {index} {kind}" for index, kind in report["inputs"].items())
    lines = [f"# {report['title']} {report['startedAt']} ({report['durationS']:.0f} s after {report['warmupS']} s "
             f"warm-up, {report['cameras']} cameras, {len(report['tiles'])} tiles)", "",
             f"Environment: {env['model']} ({env['cpu']}, {env['cpuCount']} cores, "
             f"{env['memoryBytes'] / 2**30:.0f} GiB), macOS {env['macOS']}, {env['browser']} ({env['browserMode']}).",
             "", f"Inputs: {inputs}.", "",
             "Thermal (`pmset -g therm`) before: " + "; ".join(env["thermalBefore"]) + ". After: "
             + "; ".join(env["thermalAfter"]) + ".", "",
             "Display rate is presented / received frames. Every fragment carries 3 frames, so it is a lower bound "
             "of the PRD fragment display rate (fragments with at least one presented frame).", "",
             "## Tiles (browser)", "",
             "| tile | display latency p50 / p95 / p99 / max ms | frames received | presented | display rate |",
             "|---|---|---|---|---|"]
    for name, tile in report["tiles"].items():
        latency = tile["displayLatencyMs"]
        rate = "-" if tile["displayRate"] is None else f"{tile['displayRate'] * 100:.2f}%"
        lines.append(f"| {name} | {ms(latency, 'p50')} / {ms(latency, 'p95')} / {ms(latency, 'p99')} / "
                     f"{ms(latency, 'max')} | {tile['framesReceived']} | {tile['framesPresented']} | {rate} |")
    lines += ["", "## Live sockets", "",
              "| socket | fragments | lost | capture->verified p50 / p95 / p99 ms | send->auth p50 / p95 / p99 ms |",
              "|---|---|---|---|---|"]
    for name, entry in report["sockets"].items():
        cv = entry["captureToVerifiedMs"]
        sa = entry.get("sendToAuthMs", {})
        lines.append(f"| {name} | {entry['fragments']} | {entry['lost']} | {ms(cv, 'p50')} / {ms(cv, 'p95')} / "
                     f"{ms(cv, 'p99')} | {ms(sa, 'p50')} / {ms(sa, 'p95')} / {ms(sa, 'p99')} |")
    if "capture" in report:
        lines += ["", "## YouTube tab capture", "", "```json", json.dumps(report["capture"], indent=1), "```"]
    lines += ["", "## Drop and failure counters (delta)", "", "```json",
              json.dumps(report["counters"], indent=1), "```", "",
              "## Crypto calls during the run (delta per process)", "",
              "| process | AES-GCM seal | AES-GCM open | HMAC Kmac | HMAC tag | chain SHA-256 | HPKE seal/open | "
              "signature sign / verify |", "|---|---|---|---|---|---|---|---|"]
    for name, c in report["crypto"].items():
        lines.append(f"| {name} | {c['aesGcmSeal']} | {c['aesGcmOpen']} | {c['hmacMacKey']} | {c['hmacMediaTag']} | "
                     f"{c['chainSha256']} | {c['hpkeSeal']} / {c['hpkeOpen']} | "
                     f"{c['signatureSign']} / {c['signatureVerify']} |")
    lines += ["", "## Processes", "", "| process | CPU avg % | CPU max % | RSS max MiB | RSS growth MiB | restarted |",
              "|---|---|---|---|---|---|"]
    for name, p in report["processes"].items():
        rss = "-" if p["rssMaxBytes"] is None else f"{p['rssMaxBytes'] / 2**20:.0f}"
        growth = "-" if p["rssGrowthBytes"] is None else f"{p['rssGrowthBytes'] / 2**20:+.1f}"
        lines.append(f"| {name} | {p['cpuAvg']} | {p['cpuMax']} | {rss} | {growth} | {p['restarted']} |")
    return "\n".join(lines) + "\n"
