"""Dashboard window launcher (v1.1, DEMO_MODE only).

One dedicated Chrome with a temporary profile (deleted when it exits), driven over
--remote-debugging-pipe: there is no debugging port, so no other process or web page can
reach it. It opens only URLs built from the dashboard registry (https://<host>:<port>/ of a
known dashboard, plus a login-ticket fragment); clients name dashboards by key and never
supply a URL, an argument or a command. TLS stays verified: only the UI certificate's public
key is accepted for the local dashboards (--ignore-certificate-errors-spki-list); system trust
is not changed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from .instances import Dashboard

log = logging.getLogger("supervisor.launcher")

CALL_TIMEOUT_S = 15.0
CLOSE_TIMEOUT_S = 5.0
CASCADE_PX = 32
DEFAULT_SCREEN = {"left": 0, "top": 25, "width": 1440, "height": 875}
# Chrome never makes a browser window narrower than this (Chrome 159 widens a 266 px request to 500 px).
MIN_WINDOW_WIDTH = 500

# Moves the two pipe ends to fds 3 (commands in) and 4 (replies out), then becomes Chrome.
PIPE_WRAPPER = (
    "import fcntl, os, sys\n"
    "r, w = int(sys.argv[1]), int(sys.argv[2])\n"
    "a, b = fcntl.fcntl(r, fcntl.F_DUPFD, 10), fcntl.fcntl(w, fcntl.F_DUPFD, 10)\n"
    "os.dup2(a, 3); os.dup2(b, 4)\n"
    "[os.close(fd) for fd in {a, b, r, w} - {3, 4}]\n"
    "os.execv(sys.argv[3], sys.argv[3:])\n"
)


class LauncherError(Exception):
    pass


def grid(layout: str, count: int) -> tuple[int, int]:
    if layout == "auto":
        columns = max(1, math.ceil(math.sqrt(count)))
        return columns, max(1, math.ceil(count / columns))
    columns, rows = (int(part) for part in layout.split("x"))
    return columns, rows


def window_bounds(layout: str, count: int, screen: dict) -> list[dict]:
    """Grid cells left-to-right, top-to-bottom; windows beyond the grid cascade over it.

    Columns narrower than Chrome's minimum window width overlap evenly instead, so the
    rightmost column still ends at the screen edge.
    """
    columns, rows = grid(layout, count)
    cell_width, height = screen["width"] // columns, screen["height"] // rows
    width = max(cell_width, MIN_WINDOW_WIDTH)
    step = cell_width if width == cell_width else max(0, screen["width"] - width) // max(1, columns - 1)
    bounds = []
    for i in range(count):
        cell, layer = i % (columns * rows), i // (columns * rows)
        bounds.append({"left": screen["left"] + (cell % columns) * step + layer * CASCADE_PX,
                       "top": screen["top"] + (cell // columns) * height + layer * CASCADE_PX,
                       "width": width, "height": height})
    return bounds


class ChromeLauncher:
    def __init__(self, browser_path: str, spki_pin: str, profile_root: Path, headless: bool,
                 log_path: Path | None = None) -> None:
        self.browser_path = browser_path
        self.spki_pin = spki_pin
        self.profile_root = profile_root
        self.headless = headless
        self.log_path = log_path
        self.process: asyncio.subprocess.Process | None = None
        self.profile: Path | None = None
        self.error: str | None = None
        self._writer: asyncio.WriteTransport | None = None
        self._reader_task: asyncio.Task | None = None
        self._pending: dict[int, asyncio.Future] = {}
        self._next_id = 0
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ process
    @property
    def running(self) -> bool:
        return self.process is not None and self.process.returncode is None and self._reader_task is not None \
            and not self._reader_task.done()

    def available(self) -> bool:
        return os.access(self.browser_path, os.X_OK)

    async def _ensure(self) -> None:
        if self.running:
            return
        await self._cleanup()
        if not self.available():
            raise LauncherError(f"Chrome not found at {self.browser_path} (set DEMO_BROWSER)")
        self.profile_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.profile = Path(tempfile.mkdtemp(prefix="launcher-", dir=self.profile_root))
        args = [self.browser_path, f"--user-data-dir={self.profile}", "--remote-debugging-pipe",
                "--no-first-run", "--no-default-browser-check", "--no-startup-window", "--use-mock-keychain",
                "--disable-background-networking", "--disable-sync",
                f"--ignore-certificate-errors-spki-list={self.spki_pin}",
                "--autoplay-policy=no-user-gesture-required",
                # Background dashboards keep playing and sending; Chrome must not throttle hidden windows.
                "--disable-backgrounding-occluded-windows", "--disable-renderer-backgrounding",
                "--disable-background-timer-throttling"]
        if self.headless:
            args.append("--headless=new")
        to_chrome_r, to_chrome_w = os.pipe()
        from_chrome_r, from_chrome_w = os.pipe()
        stderr = open(self.log_path, "ab") if self.log_path else asyncio.subprocess.DEVNULL
        try:
            self.process = await asyncio.create_subprocess_exec(
                sys.executable, "-c", PIPE_WRAPPER, str(to_chrome_r), str(from_chrome_w), *args,
                pass_fds=(to_chrome_r, from_chrome_w), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL, stderr=stderr, start_new_session=True)
        finally:
            os.close(to_chrome_r)
            os.close(from_chrome_w)
            if self.log_path:
                stderr.close()
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=16 * 1024 * 1024)
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), os.fdopen(from_chrome_r, "rb", 0))
        self._writer, _ = await loop.connect_write_pipe(asyncio.Protocol, os.fdopen(to_chrome_w, "wb", 0))
        self._reader_task = asyncio.create_task(self._read(reader), name="launcher-cdp")
        version = await self.call("Browser.getVersion")
        self.error = None
        log.info("launcher started %s (pid %s, headless=%s)", version.get("product"), self.process.pid,
                 self.headless)

    async def _read(self, reader: asyncio.StreamReader) -> None:
        try:
            while True:
                raw = await reader.readuntil(b"\0")
                try:
                    message = json.loads(raw[:-1])
                except ValueError:
                    continue
                future = self._pending.pop(message.get("id"), None) if "id" in message else None
                if future is not None and not future.done():
                    future.set_result(message)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(LauncherError("browser closed"))
            self._pending.clear()

    async def call(self, method: str, params: dict | None = None, session: str | None = None) -> dict:
        if self._writer is None or self._writer.is_closing():
            raise LauncherError("browser is not running")
        self._next_id += 1
        message = {"id": self._next_id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        future = asyncio.get_running_loop().create_future()
        self._pending[self._next_id] = future
        self._writer.write(json.dumps(message).encode() + b"\0")
        try:
            reply = await asyncio.wait_for(future, CALL_TIMEOUT_S)
        except asyncio.TimeoutError as exc:
            self._pending.pop(message["id"], None)
            raise LauncherError(f"{method} timed out") from exc
        if "error" in reply:
            raise LauncherError(f"{method}: {reply['error'].get('message')}")
        return reply.get("result", {})

    async def _cleanup(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            await asyncio.gather(self._reader_task, return_exceptions=True)
            self._reader_task = None
        if self._writer is not None:
            self._writer.close()
            self._writer = None
        if self.process is not None and self.process.returncode is None:
            self.process.kill()
            await self.process.wait()
        self.process = None
        if self.profile is not None:
            shutil.rmtree(self.profile, ignore_errors=True)
            self.profile = None

    async def close(self) -> None:
        async with self._lock:
            if self.running:
                try:
                    await asyncio.wait_for(self.call("Browser.close"), CLOSE_TIMEOUT_S)
                    await asyncio.wait_for(self.process.wait(), CLOSE_TIMEOUT_S)
                except (LauncherError, asyncio.TimeoutError):
                    pass
            await self._cleanup()

    # ------------------------------------------------------------------ windows
    @staticmethod
    def _key_for(url: str, dashboards: dict[tuple[str, int], Dashboard]) -> str | None:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.path.startswith("/player/"):
            return None
        dashboard = dashboards.get((parts.hostname or "", parts.port or 443))
        return dashboard.key if dashboard else None

    async def _pages(self, known: list[Dashboard], host: str) -> list[dict]:
        index = {(h, d.port): d for d in known for h in (host, "localhost", "127.0.0.1")}
        targets = (await self.call("Target.getTargets")).get("targetInfos", [])
        pages = []
        for target in targets:
            if target.get("type") != "page":
                continue
            pages.append({"targetId": target["targetId"], "url": target.get("url", ""),
                          "title": target.get("title", ""), "key": self._key_for(target.get("url", ""), index)})
        return pages

    async def windows(self, known: list[Dashboard], host: str) -> list[dict]:
        async with self._lock:
            if not self.running:
                return []
            return [p for p in await self._pages(known, host) if p["key"]]

    async def open(self, wanted: list[Dashboard], known: list[Dashboard], host: str,
                   fragment: Callable[[Dashboard], str | None], refresh: set[str] = frozenset()) -> dict[str, dict]:
        """Opens a window per dashboard that has none; existing windows are reused and brought forward.

        Existing windows listed in `refresh` (signed out, e.g. after Reset Demo) are navigated
        to their dashboard again with a new fragment instead of being left on the login form.
        """
        async with self._lock:
            await self._ensure()
            existing: dict[str, dict] = {}
            for page in await self._pages(known, host):
                if page["key"] and page["key"] not in existing:
                    existing[page["key"]] = page
            results: dict[str, dict] = {}
            for dashboard in wanted:
                page = existing.get(dashboard.key)
                try:
                    url = dashboard.url(host)
                    if page is not None:
                        await self.call("Target.activateTarget", {"targetId": page["targetId"]})
                        extra = fragment(dashboard) if dashboard.key in refresh else None
                        if extra:
                            await self._navigate(page["targetId"], url + extra)
                        results[dashboard.key] = {"result": "RELOADED" if extra else "EXISTING",
                                                  "targetId": page["targetId"]}
                        continue
                    extra = fragment(dashboard)
                    created = await self.call("Target.createTarget", {"url": url + (extra or ""), "newWindow": True})
                    results[dashboard.key] = {"result": "OPENED", "targetId": created["targetId"]}
                except LauncherError as exc:
                    results[dashboard.key] = {"result": "FAILED", "error": str(exc)}
            return results

    async def _navigate(self, target_id: str, url: str) -> None:
        attached = await self.call("Target.attachToTarget", {"targetId": target_id, "flatten": True})
        try:
            await self.call("Page.navigate", {"url": url}, attached["sessionId"])
        finally:
            await self.call("Target.detachFromTarget", {"sessionId": attached["sessionId"]})

    async def close_window(self, key: str, known: list[Dashboard], host: str) -> bool:
        async with self._lock:
            if not self.running:
                return False
            closed = False
            for page in await self._pages(known, host):
                if page["key"] == key:
                    await self.call("Target.closeTarget", {"targetId": page["targetId"]})
                    closed = True
            return closed

    async def close_removed(self, ports: set[int], known: list[Dashboard], host: str) -> int:
        """Closes windows still on a dashboard port whose instance was removed (the configuration shrank)."""
        async with self._lock:
            if not self.running:
                return 0
            closed = 0
            for page in await self._pages(known, host):
                parts = urlsplit(page["url"])
                if (page["key"] is None and parts.scheme == "https" and parts.port in ports
                        and parts.hostname in (host, "localhost", "127.0.0.1")
                        and not parts.path.startswith("/player/")):
                    await self.call("Target.closeTarget", {"targetId": page["targetId"]})
                    closed += 1
            return closed

    async def screen(self, page: dict) -> dict:
        attached = await self.call("Target.attachToTarget", {"targetId": page["targetId"], "flatten": True})
        try:
            result = await self.call("Runtime.evaluate", {
                "expression": "({left: screen.availLeft, top: screen.availTop, width: screen.availWidth, "
                              "height: screen.availHeight})", "returnByValue": True}, attached["sessionId"])
            value = result.get("result", {}).get("value") or {}
        finally:
            await self.call("Target.detachFromTarget", {"sessionId": attached["sessionId"]})
        if all(isinstance(value.get(k), int) for k in ("left", "top", "width", "height")) and value["width"] > 0:
            return value
        return dict(DEFAULT_SCREEN)

    async def arrange(self, layout: str, order: list[Dashboard], known: list[Dashboard], host: str,
                      screen: dict | None, targets: dict[str, str] | None = None) -> list[dict]:
        """Places the launched windows in `order`; `targets` adds windows whose page has not committed yet."""
        async with self._lock:
            if not self.running:
                raise LauncherError("no launched windows")
            pages = {p["key"]: p for p in await self._pages(known, host) if p["key"]}
            for key, target_id in (targets or {}).items():
                pages.setdefault(key, {"targetId": target_id})
            placed = [(d, pages[d.key]) for d in order if d.key in pages]
            if not placed:
                raise LauncherError("no launched windows")
            if screen is None:
                try:
                    screen = await self.screen(placed[0][1])
                except LauncherError:
                    screen = dict(DEFAULT_SCREEN)
            area = screen
            result = []
            for (dashboard, page), bounds in zip(placed, window_bounds(layout, len(placed), area)):
                window = await self.call("Browser.getWindowForTarget", {"targetId": page["targetId"]})
                await self.call("Browser.setWindowBounds", {"windowId": window["windowId"],
                                                            "bounds": {"windowState": "normal"}})
                await self.call("Browser.setWindowBounds", {"windowId": window["windowId"], "bounds": bounds})
                actual = await self.call("Browser.getWindowBounds", {"windowId": window["windowId"]})
                result.append({"key": dashboard.key, "requested": bounds, "bounds": actual.get("bounds")})
            return result

    def public(self) -> dict:
        return {"running": self.running, "available": self.available(), "headless": self.headless,
                "pid": self.process.pid if self.running else None, "error": self.error}
