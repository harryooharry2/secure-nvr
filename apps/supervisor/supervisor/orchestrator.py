"""Demo orchestration (v1.1, DEMO_MODE only): Start / Stop / Reset Demo.

Every step uses the interfaces a person would use: registrations and access requests are
approved through the Security Server's approval API as the demo approver account (audited as
ui:security_admin; only when DEMO_AUTO_APPROVE is on, otherwise the run waits for a person in
the Security dashboard), cameras stream real MP4 files through P2, Managers verify P3-P5.
Nothing is skipped or simulated; a failed step is reported with its reason and the run
continues with the instances that can proceed.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import time
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from nvrproto.errors import ApiError

from .auth import SECURITY_APPROVER
from .backends import identity_headers
from .control import call
from .demo_access import SECURITY_ACCOUNT
from .instances import Dashboard
from .runtime import SYSTEM_IDENTITY

if TYPE_CHECKING:
    from .gateway import Gateway

log = logging.getLogger("supervisor.demo")

APPROVER = identity_headers(SECURITY_ACCOUNT, (SECURITY_APPROVER,), None)
APPROVAL_REASON = "demo auto-approval (DEMO_AUTO_APPROVE)"
ENROLL_WAIT_S = 90.0
ACCESS_WAIT_S = 60.0
STREAM_WAIT_S = 45.0
VERIFY_WAIT_S = 60.0
POLL_S = 0.5


def now_ms() -> int:
    return time.time_ns() // 1_000_000


@dataclass
class DemoRun:
    kind: str
    actor: str
    run_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    status: str = "RUNNING"
    steps: list[dict] = field(default_factory=list)
    instances: dict[str, dict] = field(default_factory=dict)
    windows: dict[str, dict] = field(default_factory=dict)
    started_ms: int = field(default_factory=now_ms)
    finished_ms: int | None = None

    def step(self, name: str) -> dict:
        entry = {"name": name, "status": "RUNNING", "detail": None, "startedMs": now_ms(), "finishedMs": None}
        self.steps.append(entry)
        return entry

    def note(self, key: str, **values) -> None:
        self.instances.setdefault(key, {}).update(values)

    def public(self) -> dict:
        return {"runId": self.run_id, "kind": self.kind, "actor": self.actor, "status": self.status,
                "steps": self.steps, "instances": self.instances, "windows": self.windows,
                "startedMs": self.started_ms, "finishedMs": self.finished_ms}


def finish(entry: dict, status: str, detail: str | None = None) -> None:
    entry["status"], entry["detail"], entry["finishedMs"] = status, detail, now_ms()


class DemoController:
    def __init__(self, gw: "Gateway") -> None:
        self.gw = gw
        self.run: DemoRun | None = None
        self._task: asyncio.Task | None = None

    @property
    def busy(self) -> bool:
        return self._task is not None and not self._task.done()

    def public(self) -> dict | None:
        return self.run.public() if self.run else None

    def _launch(self, run: DemoRun, coroutine) -> dict:
        if self.busy:
            raise ApiError(409, "DEMO_BUSY", "another demo operation is still running", retryable=True)
        self.run = run
        self._task = asyncio.create_task(self._guard(run, coroutine), name=f"demo-{run.kind.lower()}")
        return {"runId": run.run_id, "kind": run.kind, "status": run.status}

    async def _guard(self, run: DemoRun, coroutine) -> None:
        hub = self.gw.hub
        hub.record(f"DEMO_{run.kind}", f"데모 {run.kind} 시작 ({run.actor})")
        try:
            await coroutine
            failed = [s for s in run.steps if s["status"] == "FAILED"]
            partial = [s for s in run.steps if s["status"] == "PARTIAL"]
            run.status = "FAILED" if failed else ("PARTIAL" if partial else "SUCCEEDED")
        except Exception as exc:  # the run reports every failure instead of crashing the gateway
            log.exception("demo %s failed", run.kind)
            run.status = "FAILED"
            running = [s for s in run.steps if s["status"] == "RUNNING"]
            for entry in running:
                finish(entry, "FAILED", exc.message if isinstance(exc, ApiError) else f"{type(exc).__name__}: {exc}")
        run.finished_ms = now_ms()
        hub.record(f"DEMO_{run.kind}", f"데모 {run.kind} 완료: {run.status}",
                   "info" if run.status == "SUCCEEDED" else "warn")
        self.gw.monitor.poke()

    async def wait(self) -> None:
        if self._task is not None:
            await asyncio.gather(self._task, return_exceptions=True)

    # ------------------------------------------------------------------ entry points
    def start(self, actor: str, cameras: int | None, managers: int | None, open_windows: bool,
              screen: dict | None) -> dict:
        run = DemoRun("START", actor)
        return self._launch(run, self._start(run, cameras, managers, open_windows, screen))

    def stop(self, actor: str) -> dict:
        run = DemoRun("STOP", actor)
        return self._launch(run, self._stop(run))

    def reset(self, actor: str, keep_session: str | None) -> dict:
        run = DemoRun("RESET", actor)
        return self._launch(run, self._reset(run, keep_session))

    # ------------------------------------------------------------------ Start Demo
    async def _start(self, run: DemoRun, cameras: int | None, managers: int | None, open_windows: bool,
                     screen: dict | None) -> None:
        gw = self.gw
        entry = run.step("구성 적용")
        target_cameras = cameras if cameras is not None else len(gw.topology.running("camera"))
        target_managers = managers if managers is not None else len(gw.topology.running("manager"))
        result = await gw.control.apply_counts(target_cameras, target_managers, run.actor)
        job = await gw.control.wait_topology(result.get("jobId"))
        if job is not None and job["status"] != "SUCCEEDED":
            finish(entry, "PARTIAL", f"topology job {job['status']}")
        else:
            finish(entry, "DONE", f"Camera {target_cameras}, Manager {target_managers}")

        entry = run.step("서비스 확인")
        problems = await self._check_services()
        finish(entry, "FAILED" if problems else "DONE", "; ".join(problems) or None)
        if problems:
            return

        entry = run.step("대시보드·데모 계정 준비")
        await gw.after_topology_change()
        unavailable = [d.key for d in gw.dashboards.current() if not gw.listeners.listening(d.port)]
        finish(entry, "PARTIAL" if unavailable else "DONE",
               f"리스너 없음: {', '.join(unavailable)}" if unavailable else None)

        if open_windows:
            entry = run.step("대시보드 창 열기")
            try:
                run.windows = await gw.launch_dashboards(gw.launch_targets(), run.actor)
                failed = [k for k, v in run.windows.items() if v["result"] in ("FAILED", "UNAVAILABLE")]
                finish(entry, "PARTIAL" if failed else "DONE",
                       f"실패: {', '.join(failed)}" if failed else f"{len(run.windows)}개 창")
            except ApiError as exc:
                finish(entry, "PARTIAL", exc.message)

        entry = run.step("NVR 등록")
        try:
            await self._enroll_nvr()
            finish(entry, "DONE")
        except ApiError as exc:
            finish(entry, "FAILED", exc.message)
            return

        cameras_list = gw.dashboards.instances("camera")
        managers_list = gw.dashboards.instances("manager")
        entry = run.step("Camera 등록·배정")
        outcomes = await asyncio.gather(*(self._enroll_agent(run, d) for d in cameras_list))
        finish(entry, "DONE" if all(outcomes) else "PARTIAL")

        entry = run.step("Manager 등록·권한·접속")
        outcomes = await asyncio.gather(*(self._prepare_manager(run, d) for d in managers_list))
        finish(entry, "DONE" if all(outcomes) else "PARTIAL")

        entry = run.step("기본 영상 적재")
        ready = await asyncio.gather(*(self._load_default_video(run, d) for d in cameras_list))
        missing = [d.name for d, ok in zip(cameras_list, ready) if not ok]
        finish(entry, "PARTIAL" if missing else "DONE", f"영상 없음/오류: {', '.join(missing)}" if missing else None)

        entry = run.step("송신 시작")
        streaming = await asyncio.gather(*(self._start_camera(run, d) for d, ok in zip(cameras_list, ready) if ok))
        live = sum(1 for ok in streaming if ok)
        finish(entry, "DONE" if streaming and all(streaming) else "PARTIAL", f"{live}/{len(cameras_list)} 송신")

        entry = run.step("Manager 수신·복호·TESLA 검증")
        verified = await self._wait_verified(run, managers_list, live)
        finish(entry, "DONE" if verified else "PARTIAL",
               f"{sum(1 for v in run.instances.values() if v.get('verified'))}/{len(managers_list)} Manager")

    async def _check_services(self) -> list[str]:
        gw = self.gw
        problems = []
        for name, backend in (("Security Server", gw.backends.security), ("NVR Server", gw.backends.nvr)):
            try:
                status, _ = await backend.call("GET", "/health", SYSTEM_IDENTITY, timeout_s=3.0)
                if status != 200:
                    problems.append(f"{name} HTTP {status}")
            except ApiError as exc:
                problems.append(f"{name}: {exc.message}")
        for kind in ("camera", "manager"):
            for dashboard in gw.dashboards.instances(kind):
                backend = gw.backends.camera(dashboard.instance_id) if kind == "camera" else \
                    gw.backends.manager(dashboard.instance_id)
                try:
                    status, _ = await backend.call("GET", "/health", SYSTEM_IDENTITY, timeout_s=3.0)
                    if status != 200:
                        problems.append(f"{dashboard.name} HTTP {status}")
                except ApiError as exc:
                    problems.append(f"{dashboard.name}: {exc.message}")
        return problems

    async def _approve_registration(self, request_id: str | None, role: str) -> None:
        if not request_id:
            raise ApiError(409, "NO_REQUEST", "no registration request to approve")
        if not self.gw.settings.demo_auto_approve:
            return
        body = {"decision": "APPROVE", "reason": APPROVAL_REASON}
        if role == "camera":
            body["nvrId"] = self.gw.config.nvr_id
        status, payload = await self.gw.backends.security.call(
            "POST", f"/v1/security/registrations/{request_id}/decision", APPROVER, body, 10.0)
        if status >= 400 and (payload or {}).get("code") != "ALREADY_DECIDED":
            raise ApiError(status, (payload or {}).get("code", "APPROVAL_FAILED"),
                           (payload or {}).get("message", "approval failed"))

    async def _wait(self, probe, timeout_s: float, what: str):
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_s
        while True:
            value = await probe()
            if value:
                return value
            if loop.time() > deadline:
                hint = "" if self.gw.settings.demo_auto_approve else " (Security 화면에서 승인 필요)"
                raise ApiError(504, "TIMEOUT", f"{what} 시간 초과{hint}", retryable=True)
            await asyncio.sleep(POLL_S)

    async def _enroll_nvr(self) -> None:
        gw = self.gw
        status = await call(gw.backends.nvr, "GET", "/status", "supervisor", timeout_s=5.0)
        registration = status.get("registration") or {}
        if registration.get("status") == "ACTIVE":
            return
        if registration.get("status") != "PENDING_REVIEW":
            registration = (await call(gw.backends.nvr, "POST", "/enroll", "supervisor", {})).get("registration", {})
        await self._approve_registration(registration.get("requestId"), "nvr")

        async def active():
            current = await call(gw.backends.nvr, "GET", "/status", "supervisor", timeout_s=5.0)
            return (current.get("registration") or {}).get("status") == "ACTIVE" and current.get("listening")
        await self._wait(active, ENROLL_WAIT_S, "NVR 등록")
        gw.hub.record("NVR_REGISTERED", "NVR Server: 등록 완료")

    async def _enroll_agent(self, run: DemoRun, dashboard: Dashboard) -> bool:
        gw = self.gw
        backend = gw.agent_backend(dashboard)
        try:
            status = await call(backend, "GET", "/status", "supervisor", timeout_s=5.0)
            registration = status.get("registration") or {}
            if registration.get("status") != "ACTIVE":
                if registration.get("status") != "PENDING_REVIEW":
                    registration = (await call(backend, "POST", "/enroll", "supervisor", {})).get("registration", {})
                await self._approve_registration(registration.get("requestId"), dashboard.kind)

                async def active():
                    current = await call(backend, "GET", "/status", "supervisor", timeout_s=5.0)
                    return (current.get("registration") or {}).get("status") == "ACTIVE"
                await self._wait(active, ENROLL_WAIT_S, f"{dashboard.name} 등록")
            run.note(dashboard.key, registered=True)
            return True
        except ApiError as exc:
            run.note(dashboard.key, registered=False, error=exc.message)
            return False

    async def _prepare_manager(self, run: DemoRun, dashboard: Dashboard) -> bool:
        gw = self.gw
        if not await self._enroll_agent(run, dashboard):
            return False
        backend = gw.agent_backend(dashboard)
        try:
            status = await call(backend, "GET", "/status", "supervisor", timeout_s=5.0)
            if (status.get("access") or {}).get("status") != "APPROVED":
                reply = await call(backend, "POST", "/access-request", "supervisor", {})
                request_id = reply.get("requestId")
                if request_id and gw.settings.demo_auto_approve and reply.get("status") == "PENDING":
                    await self._approve_access(request_id)

                async def approved():
                    current = await call(backend, "GET", "/status", "supervisor", timeout_s=5.0)
                    return (current.get("access") or {}).get("status") == "APPROVED"
                await self._wait(approved, ACCESS_WAIT_S, f"{dashboard.name} 시청 권한")
            await call(backend, "POST", "/connect", "supervisor", {})

            async def ready():
                current = await call(backend, "GET", "/status", "supervisor", timeout_s=5.0)
                return current.get("connection") == "READY"
            await self._wait(ready, ACCESS_WAIT_S, f"{dashboard.name} NVR 접속")
            run.note(dashboard.key, connected=True)
            return True
        except ApiError as exc:
            run.note(dashboard.key, connected=False, error=exc.message)
            return False

    async def _approve_access(self, request_id: str) -> None:
        gw = self.gw
        status, overview = await gw.backends.security.call("GET", "/v1/security/overview", APPROVER, None, 10.0)
        row = next((r for r in (overview or {}).get("accessRequests", []) if r.get("request_id") == request_id), None)
        if status != 200 or row is None or row.get("status") != "PENDING":
            return
        status, payload = await gw.backends.security.call(
            "POST", f"/v1/access-requests/{request_id}/decision", APPROVER,
            {"decision": "APPROVE", "version": row["version"], "reason": APPROVAL_REASON,
             "nvrId": gw.config.nvr_id}, 10.0)
        if status >= 400 and (payload or {}).get("code") not in ("ALREADY_DECIDED", "VERSION_CONFLICT"):
            raise ApiError(status, (payload or {}).get("code", "APPROVAL_FAILED"),
                           (payload or {}).get("message", "access approval failed"))

    async def _load_default_video(self, run: DemoRun, dashboard: Dashboard) -> bool:
        """The configured MP4 for this camera; an existing identical asset is reused, never re-uploaded."""
        gw = self.gw
        camera_id = dashboard.instance_id
        path = gw.settings.video_for(dashboard.index)
        if not path.is_file():
            message = f"기본 영상 없음: {path.name} (DEMO_VIDEO_SOURCES, `make samples`)"
            run.note(dashboard.key, source=None, error=message)
            gw.hub.record("DEMO_SOURCE_MISSING", f"{dashboard.name}: {message}", "warn", camera_id)
            return False
        loop = gw.settings.demo_video_loop
        source = gw.sources.source(camera_id)
        size = path.stat().st_size
        asset = source.get("asset") or {}
        if source["type"] == "MP4" and asset.get("fileName") == path.name and asset.get("sizeBytes") == size \
                and source["loop"] == loop:
            run.note(dashboard.key, source=path.name)
            return True
        try:
            status = await call(gw.backends.camera(camera_id), "GET", "/status", "supervisor", timeout_s=5.0)
            if status.get("transmission") == "ENABLED":
                await call(gw.backends.camera(camera_id), "POST", "/stop", run.actor, {})
            stored = gw.sources.find_asset(camera_id, path.name, size)
            if stored is None:
                target = gw.sources.new_upload_path()
                await asyncio.to_thread(shutil.copyfile, path, target)
                target.chmod(0o600)
                stored = await gw.sources.store_upload(camera_id, path.name, target, size)
            result = gw.sources.set_source(camera_id, {"revision": source["revision"], "type": "MP4",
                                                       "assetId": stored["assetId"], "loop": loop}, False)
            gw.captures.discard(camera_id)
            gw.hub.source_changed(camera_id, result)
            run.note(dashboard.key, source=path.name)
            return True
        except ApiError as exc:
            run.note(dashboard.key, source=None, error=exc.message)
            gw.hub.record("DEMO_SOURCE_FAILED", f"{dashboard.name}: 기본 영상 적재 실패 ({exc.message})", "warn",
                          camera_id)
            return False

    async def _start_camera(self, run: DemoRun, dashboard: Dashboard) -> bool:
        gw = self.gw
        camera_id = dashboard.instance_id
        try:
            await gw.control.camera_action(camera_id, "start", run.actor)

            async def playing():
                status = await call(gw.backends.camera(camera_id), "GET", "/status", "supervisor", timeout_s=5.0)
                return status.get("state") == "PLAYING"
            await self._wait(playing, STREAM_WAIT_S, f"{dashboard.name} 송신")
            run.note(dashboard.key, streaming=True)
            return True
        except ApiError as exc:
            run.note(dashboard.key, streaming=False, error=exc.message)
            return False

    async def _wait_verified(self, run: DemoRun, managers: list[Dashboard], expected: int) -> bool:
        """Each connected Manager decrypts and TESLA-verifies every streaming camera (or the wait times out)."""
        if expected == 0 or not managers:
            return expected > 0 or not managers
        gw = self.gw
        loop = asyncio.get_running_loop()
        deadline = loop.time() + VERIFY_WAIT_S
        pending = {d.key: d for d in managers if run.instances.get(d.key, {}).get("connected")}
        while pending and loop.time() < deadline:
            snapshot = await gw.monitor.poll()
            for row in snapshot["managers"]:
                if row["key"] in pending and row["activeStreams"] >= expected and row["tesla"] == "OK" \
                        and row["decryption"] == "OK":
                    run.note(row["key"], verified=True, activeStreams=row["activeStreams"])
                    del pending[row["key"]]
            await asyncio.sleep(POLL_S)
        for key in pending:
            run.note(key, verified=False, error="TESLA 검증 시간 초과")
        return not pending and all(run.instances.get(d.key, {}).get("verified") for d in managers)

    # ------------------------------------------------------------------ Stop / Reset
    async def _stop(self, run: DemoRun) -> None:
        gw = self.gw
        entry = run.step("송신 중지")
        cameras = gw.dashboards.instances("camera")

        async def stop(dashboard: Dashboard) -> bool:
            try:
                await call(gw.backends.camera(dashboard.instance_id), "POST", "/stop", run.actor, {})
                gw.captures.discard(dashboard.instance_id)
                run.note(dashboard.key, streaming=False)
                return True
            except ApiError as exc:
                run.note(dashboard.key, error=exc.message)
                return False
        outcomes = await asyncio.gather(*(stop(d) for d in cameras))
        finish(entry, "DONE" if all(outcomes) else "PARTIAL", f"{sum(outcomes)}/{len(cameras)} Camera")

        entry = run.step("전달 중단·자원 해제 확인")
        leftovers = await self._wait_released(cameras)
        finish(entry, "PARTIAL" if leftovers else "DONE",
               f"남은 인코더 {leftovers}개" if leftovers else "FFmpeg 0, 송신 스트림 0")

    async def _wait_released(self, cameras: list[Dashboard]) -> int:
        """Encoder processes still owned by camera agents after the stop (0 once resources are released)."""
        gw = self.gw
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 10.0
        while True:
            count = gw.encoder_processes([d.instance_id for d in cameras])
            if count == 0 or loop.time() > deadline:
                return count
            await asyncio.sleep(0.25)

    async def _reset(self, run: DemoRun, keep_session: str | None) -> None:
        gw = self.gw
        await self._stop(run)

        entry = run.step("런타임 상태·카운터 초기화")
        problems = []
        for name, backend in [("NVR", gw.backends.nvr)] + [
                (d.name, gw.backends.manager(d.instance_id)) for d in gw.dashboards.instances("manager")]:
            try:
                await call(backend, "POST", "/stats/reset", run.actor, {})
            except ApiError as exc:
                problems.append(f"{name}: {exc.message}")
        finish(entry, "PARTIAL" if problems else "DONE", "; ".join(problems) or None)

        entry = run.step("데모 세션·티켓 무효화")
        revoked = gw.sessions.revoke_where(lambda s: s.demo and s.token_hash != keep_session)
        tickets = gw.tickets.clear()
        finish(entry, "DONE", f"세션 {revoked}개, 티켓 {tickets}개")

        entry = run.step("시청 보안 컨텍스트 재초기화 (K_view 교체)")
        try:
            await call(gw.backends.nvr, "POST", "/rekey", run.actor, {})
            finish(entry, "DONE", "새 키 세대 g+1 (P5)")
        except ApiError as exc:
            finish(entry, "PARTIAL", exc.message)

        entry = run.step("기본 구성 복원")
        defaults = (gw.settings.default_cameras, gw.settings.default_managers)
        result = await gw.control.apply_counts(*defaults, run.actor)
        job = await gw.control.wait_topology(result.get("jobId"))
        finish(entry, "PARTIAL" if job is not None and job["status"] != "SUCCEEDED" else "DONE",
               f"Camera {defaults[0]}, Manager {defaults[1]}")
        gw.hub.clear()
        gw.hub.record("DEMO_RESET", f"데모 초기화 완료 ({run.actor}): 계정·인증서·영구 키·영상 자산은 유지")
