"""Lab topology (PRD R-01): plan / apply / jobs / retry for Camera and Manager counts.

New instances get uuid5(namespace, "<revision>:<kind>:<slot>") ids, so replaying a plan for
the same revision yields the same ids and never duplicates. Removal asks the agent to
self-decommission with its own certificate (Security revokes; NVR rekeys and reports
`applied`) before the process is stopped. New Manager accounts are never auto-approved.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Protocol

from nvrproto.db import Database
from nvrproto.errors import ApiError

from .auth import VIEWER, AccountStore, SessionStore, append_credentials, generate_password
from .util import utc_now

log = logging.getLogger("supervisor.topology")

KINDS = ("camera", "manager")
# Defaults when no settings are given; the Supervisor passes the configured limits (settings.py, 1..16).
DEFAULT_LIMITS = {"camera": (1, 16), "manager": (1, 16)}
DEFAULT_COUNTS = {"camera": 2, "manager": 2}


class AgentControl(Protocol):
    async def start_agent(self, kind: str, instance_id: str) -> int | None: ...
    async def decommission_agent(self, kind: str, instance_id: str) -> None: ...
    async def stop_agent(self, kind: str, instance_id: str) -> None: ...
    async def cleanup_camera(self, camera_id: str) -> None: ...


def viewer_username(manager_id: str) -> str:
    return f"viewer-{manager_id.replace('-', '')[:8]}"


@dataclass
class Plan:
    revision: int
    current: dict[str, int]
    target: dict[str, int]
    add: dict[str, list[dict]] = field(default_factory=lambda: {"camera": [], "manager": []})
    remove: dict[str, list[str]] = field(default_factory=lambda: {"camera": [], "manager": []})

    def public(self) -> dict:
        return {
            "current": {"cameraCount": self.current["camera"], "managerCount": self.current["manager"]},
            "target": {"cameraCount": self.target["camera"], "managerCount": self.target["manager"]},
            "addCameras": self.add["camera"], "addManagers": self.add["manager"],
            "removeCameras": self.remove["camera"], "removeManagers": self.remove["manager"],
        }

    @property
    def empty(self) -> bool:
        return not any(self.add.values()) and not any(self.remove.values())


class TopologyService:
    def __init__(self, db: Database, accounts: AccountStore, sessions: SessionStore, control: AgentControl,
                 namespace: str, credentials_file, limits: dict | None = None, defaults: dict | None = None) -> None:
        self.limits = dict(limits or DEFAULT_LIMITS)
        self.defaults = dict(defaults or DEFAULT_COUNTS)
        self.observers: list = []
        self.db = db
        self.accounts = accounts
        self.sessions = sessions
        self.control = control
        self.namespace = uuid.UUID(namespace)
        self.credentials_file = credentials_file
        self._job_lock = asyncio.Lock()
        self._running_job: str | None = None
        self._tasks: set[asyncio.Task] = set()
        self._credentials: dict[str, list[dict]] = {}

    # ------------------------------------------------------------------ queries
    def revision(self) -> int:
        row = self.db.one("SELECT revision FROM topology WHERE id = 1")
        return int(row["revision"]) if row else 0

    def running(self, kind: str) -> list[dict]:
        rows = self.db.query("SELECT id, slot_index, status, pid FROM instances "
                             "WHERE kind = ? AND desired = 'RUNNING' ORDER BY slot_index", (kind,))
        return [dict(row) for row in rows]

    def snapshot(self) -> dict:
        cameras = [{"id": r["id"], "index": r["slot_index"], "status": r["status"]} for r in self.running("camera")]
        managers = [{"id": r["id"], "index": r["slot_index"], "status": r["status"],
                     "viewerUsername": viewer_username(r["id"])} for r in self.running("manager")]
        removing = [dict(r) for r in self.db.query(
            "SELECT id, kind, slot_index AS 'index', status FROM instances "
            "WHERE desired = 'REMOVED' AND status != 'REMOVED'")]
        return {"revision": self.revision(), "cameras": cameras, "managers": managers, "removing": removing,
                "limits": {"min": min(lo for lo, _ in self.limits.values()),
                           "max": max(hi for _, hi in self.limits.values()),
                           **{kind: {"min": lo, "max": hi} for kind, (lo, hi) in self.limits.items()}},
                "activeJobId": self._running_job}

    def job(self, job_id: str, reveal_credentials: bool = False) -> dict:
        row = self.db.one("SELECT * FROM jobs WHERE job_id = ?", (job_id,))
        if row is None:
            raise ApiError(404, "NOT_FOUND", "job not found")
        items = [{"targetId": r["target_id"], "kind": r["kind"], "action": r["action"], "status": r["status"],
                  "error": r["error"]}
                 for r in self.db.query("SELECT * FROM job_items WHERE job_id = ? ORDER BY kind, action, target_id",
                                        (job_id,))]
        result = {"jobId": row["job_id"], "kind": row["kind"], "status": row["status"], "revision": row["revision"],
                  "createdAt": row["created_at"], "finishedAt": row["finished_at"],
                  "parentJobId": row["parent_job_id"], "items": items, "credentials": []}
        if reveal_credentials and row["status"] != "RUNNING":
            result["credentials"] = self._credentials.pop(job_id, [])
        return result

    def jobs(self, limit: int = 20) -> list[dict]:
        rows = self.db.query("SELECT job_id FROM jobs ORDER BY created_at DESC LIMIT ?", (limit,))
        return [self.job(row["job_id"]) for row in rows]

    # ------------------------------------------------------------------ planning
    def _free_slots(self, kind: str, count: int) -> list[int]:
        used = {row["slot_index"] for row in self.running(kind)}
        slots, candidate = [], 1
        while len(slots) < count:
            if candidate not in used:
                slots.append(candidate)
            candidate += 1
        return slots

    def instance_id(self, revision: int, kind: str, slot: int) -> str:
        return str(uuid.uuid5(self.namespace, f"{revision}:{kind}:{slot}"))

    def plan(self, camera_count: int, manager_count: int, remove_ids: list[str], revision: int) -> Plan:
        current_revision = self.revision()
        if revision != current_revision:
            raise ApiError(409, "REVISION_CONFLICT", f"topology revision is {current_revision}")
        target = {"camera": camera_count, "manager": manager_count}
        for kind, count in target.items():
            low, high = self.limits[kind]
            if type(count) is not int or not low <= count <= high:
                raise ApiError(422, "OUT_OF_RANGE", f"{kind} count must be {low}..{high}")
        if len(set(remove_ids)) != len(remove_ids):
            raise ApiError(422, "DUPLICATE_ID", "removeIds contains duplicates")
        running = {kind: {row["id"] for row in self.running(kind)} for kind in KINDS}
        plan = Plan(current_revision, {kind: len(running[kind]) for kind in KINDS}, target)
        for target_id in remove_ids:
            kind = next((k for k in KINDS if target_id in running[k]), None)
            if kind is None:
                raise ApiError(422, "UNKNOWN_ID", f"{target_id} is not a running instance")
            plan.remove[kind].append(target_id)
        for kind in KINDS:
            delta = target[kind] - plan.current[kind]
            if delta < 0 and len(plan.remove[kind]) != -delta:
                raise ApiError(422, "REMOVE_COUNT_MISMATCH",
                               f"select exactly {-delta} {kind} id(s) to remove")
            if delta >= 0 and plan.remove[kind]:
                raise ApiError(422, "REMOVE_COUNT_MISMATCH", f"{kind} count does not decrease")
            for slot in self._free_slots(kind, max(delta, 0)):
                plan.add[kind].append({"id": self.instance_id(current_revision + 1, kind, slot), "index": slot})
        return plan

    # ------------------------------------------------------------------ applying
    def ensure_initialized(self) -> str | None:
        """First start: revision 0 and a system job creating the default cameras / managers (settings)."""
        if self.db.one("SELECT 1 FROM topology WHERE id = 1") is not None:
            return None
        self.db.execute("INSERT INTO topology (id, revision, namespace) VALUES (1, 0, ?)", (str(self.namespace),))
        plan = self.plan(self.defaults["camera"], self.defaults["manager"], [], 0)
        return self._commit(plan, "system", {"bootstrap": True})

    async def apply(self, camera_count: int, manager_count: int, remove_ids: list[str], revision: int,
                    actor: str) -> dict:
        if self._running_job is not None:
            raise ApiError(409, "JOB_RUNNING", "another topology job is still running", retryable=True)
        plan = self.plan(camera_count, manager_count, remove_ids, revision)
        if plan.empty:
            raise ApiError(422, "NO_CHANGE", "target equals the current topology")
        request = {"cameraCount": camera_count, "managerCount": manager_count, "removeIds": remove_ids,
                   "revision": revision}
        job_id = self._commit(plan, actor, request)
        self.start_job(job_id)
        return {"jobId": job_id, "revision": plan.revision + 1}

    def _commit(self, plan: Plan, actor: str, request: dict, parent: str | None = None) -> str:
        job_id = str(uuid.uuid4())
        now = utc_now()
        with self.db.tx() as conn:
            row = conn.execute("SELECT revision FROM topology WHERE id = 1").fetchone()
            if row["revision"] != plan.revision:
                raise ApiError(409, "REVISION_CONFLICT", "topology changed concurrently")
            revision = plan.revision + 1
            conn.execute("UPDATE topology SET revision = ? WHERE id = 1", (revision,))
            conn.execute("INSERT INTO jobs (job_id, kind, status, request_json, revision, actor, created_at, "
                         "parent_job_id) VALUES (?, 'TOPOLOGY', 'RUNNING', ?, ?, ?, ?, ?)",
                         (job_id, json.dumps(request), revision, actor, now, parent))
            for kind in KINDS:
                for entry in plan.add[kind]:
                    conn.execute("INSERT INTO instances (id, kind, slot_index, desired, status, created_revision, "
                                 "created_at) VALUES (?, ?, ?, 'RUNNING', 'STARTING', ?, ?)",
                                 (entry["id"], kind, entry["index"], revision, now))
                    conn.execute("INSERT INTO job_items (job_id, target_id, kind, action, status) "
                                 "VALUES (?, ?, ?, 'ADD', 'PENDING')", (job_id, entry["id"], kind))
                for target_id in plan.remove[kind]:
                    conn.execute("UPDATE instances SET desired = 'REMOVED', status = 'STOPPING' WHERE id = ?",
                                 (target_id,))
                    conn.execute("INSERT INTO job_items (job_id, target_id, kind, action, status) "
                                 "VALUES (?, ?, ?, 'REMOVE', 'PENDING')", (job_id, target_id, kind))
        return job_id

    def start_job(self, job_id: str) -> None:
        self._running_job = job_id
        task = asyncio.create_task(self._run_job(job_id), name=f"job-{job_id}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def retry(self, job_id: str, actor: str) -> dict:
        if self._running_job is not None:
            raise ApiError(409, "JOB_RUNNING", "another topology job is still running", retryable=True)
        failed = self.db.query("SELECT target_id, kind, action FROM job_items WHERE job_id = ? AND status = 'FAILED'",
                               (job_id,))
        if not failed:
            raise ApiError(409, "NOTHING_TO_RETRY", "the job has no failed items")
        retry_id = str(uuid.uuid4())
        with self.db.tx() as conn:
            revision = conn.execute("SELECT revision FROM topology WHERE id = 1").fetchone()["revision"]
            conn.execute("INSERT INTO jobs (job_id, kind, status, request_json, revision, actor, created_at, "
                         "parent_job_id) VALUES (?, 'RETRY', 'RUNNING', '{}', ?, ?, ?, ?)",
                         (retry_id, revision, actor, utc_now(), job_id))
            for row in failed:
                conn.execute("INSERT INTO job_items (job_id, target_id, kind, action, status) "
                             "VALUES (?, ?, ?, ?, 'PENDING')", (retry_id, row["target_id"], row["kind"],
                                                                 row["action"]))
                conn.execute("UPDATE job_items SET status = 'RETRIED' WHERE job_id = ? AND target_id = ?",
                             (job_id, row["target_id"]))
        self.start_job(retry_id)
        return {"jobId": retry_id}

    async def _run_job(self, job_id: str) -> None:
        async with self._job_lock:
            try:
                items = self.db.query("SELECT target_id, kind, action FROM job_items WHERE job_id = ?", (job_id,))
                credentials: list[dict] = []
                removals = [self._run_item(job_id, r["target_id"], r["kind"], r["action"], credentials)
                            for r in items if r["action"] == "REMOVE"]
                await asyncio.gather(*removals)
                additions = [self._run_item(job_id, r["target_id"], r["kind"], r["action"], credentials)
                             for r in items if r["action"] == "ADD"]
                await asyncio.gather(*additions)
                if credentials:
                    self._credentials[job_id] = credentials
                statuses = [r["status"] for r in self.db.query("SELECT status FROM job_items WHERE job_id = ?",
                                                                (job_id,))]
                failed = statuses.count("FAILED")
                status = "SUCCEEDED" if failed == 0 else ("FAILED" if failed == len(statuses) else "PARTIAL")
            except Exception:  # pragma: no cover - defensive: never leave a job RUNNING
                log.exception("topology job %s crashed", job_id)
                status = "FAILED"
            self.db.execute("UPDATE jobs SET status = ?, finished_at = ? WHERE job_id = ?",
                            (status, utc_now(), job_id))
            self._running_job = None
            log.info("topology job %s finished: %s", job_id, status)
        await self._notify()

    async def _notify(self) -> None:
        """Observers (dashboard listeners, event feeds, demo accounts) follow every topology change."""
        for observer in list(self.observers):
            try:
                await observer()
            except Exception:  # pragma: no cover - an observer must not break topology jobs
                log.exception("topology observer failed")

    async def _run_item(self, job_id: str, target_id: str, kind: str, action: str, credentials: list[dict]) -> None:
        self.db.execute("UPDATE job_items SET status = 'RUNNING', error = NULL WHERE job_id = ? AND target_id = ?",
                        (job_id, target_id))
        try:
            if action == "ADD":
                await self._add(kind, target_id, credentials)
            else:
                await self._remove(kind, target_id)
            self.db.execute("UPDATE job_items SET status = 'SUCCEEDED' WHERE job_id = ? AND target_id = ?",
                            (job_id, target_id))
        except Exception as exc:
            message = exc.message if isinstance(exc, ApiError) else f"{type(exc).__name__}: {exc}"
            log.warning("%s %s %s failed: %s", action, kind, target_id, message)
            self.db.execute("UPDATE job_items SET status = 'FAILED', error = ? WHERE job_id = ? AND target_id = ?",
                            (message[:500], job_id, target_id))
            self.db.execute("UPDATE instances SET status = 'FAILED' WHERE id = ?", (target_id,))

    async def _add(self, kind: str, instance_id: str, credentials: list[dict]) -> None:
        self.db.execute("UPDATE instances SET status = 'STARTING' WHERE id = ?", (instance_id,))
        if kind == "camera":
            self.db.execute("INSERT OR IGNORE INTO camera_sources (camera_id, revision, updated_at) VALUES (?, 1, ?)",
                            (instance_id, utc_now()))
        else:
            username = viewer_username(instance_id)
            password = generate_password()
            if self.accounts.get(username) is None:
                self.accounts.create(username, (VIEWER,), password, manager_id=instance_id)
            else:
                self.accounts.set_password(username, password)
            append_credentials(self.credentials_file, [(username, password)])
            credentials.append({"managerId": instance_id, "username": username, "password": password})
        pid = await self.control.start_agent(kind, instance_id)
        self.db.execute("UPDATE instances SET status = 'RUNNING', pid = ? WHERE id = ?", (pid, instance_id))

    async def _remove(self, kind: str, instance_id: str) -> None:
        self.db.execute("UPDATE instances SET status = 'STOPPING' WHERE id = ?", (instance_id,))
        await self.control.decommission_agent(kind, instance_id)
        await self.control.stop_agent(kind, instance_id)
        if kind == "manager":
            username = viewer_username(instance_id)
            self.accounts.disable(username)
            self.sessions.revoke_user(username)
        else:
            await self.control.cleanup_camera(instance_id)
        self.db.execute("UPDATE instances SET status = 'REMOVED', pid = NULL, removed_at = ? WHERE id = ?",
                        (utc_now(), instance_id))

    # ------------------------------------------------------------------ restart
    async def restore(self) -> None:
        """Supervisor restart: restart desired instances and resume interrupted removals."""
        self.db.execute("UPDATE jobs SET status = 'FAILED', finished_at = ? WHERE status = 'RUNNING'", (utc_now(),))
        self.db.execute("UPDATE job_items SET status = 'FAILED', error = 'supervisor restarted' "
                        "WHERE status IN ('PENDING','RUNNING')")
        for kind in KINDS:
            for row in self.running(kind):
                try:
                    if kind == "manager" and self.accounts.get(viewer_username(row["id"])) is None:
                        await self._add(kind, row["id"], [])
                        continue
                    if kind == "camera":
                        self.db.execute("INSERT OR IGNORE INTO camera_sources (camera_id, revision, updated_at) "
                                        "VALUES (?, 1, ?)", (row["id"], utc_now()))
                    pid = await self.control.start_agent(kind, row["id"])
                    self.db.execute("UPDATE instances SET status = 'RUNNING', pid = ? WHERE id = ?", (pid, row["id"]))
                except Exception as exc:
                    log.warning("could not restore %s %s: %s", kind, row["id"], exc)
                    self.db.execute("UPDATE instances SET status = 'FAILED' WHERE id = ?", (row["id"],))
        pending = self.db.query("SELECT id, kind FROM instances WHERE desired = 'REMOVED' AND status != 'REMOVED'")
        if pending:
            job_id = str(uuid.uuid4())
            with self.db.tx() as conn:
                conn.execute("INSERT INTO jobs (job_id, kind, status, request_json, revision, actor, created_at) "
                             "VALUES (?, 'RECOVER', 'RUNNING', '{}', ?, 'system', ?)",
                             (job_id, self.revision(), utc_now()))
                for row in pending:
                    conn.execute("INSERT INTO job_items (job_id, target_id, kind, action, status) "
                                 "VALUES (?, ?, ?, 'REMOVE', 'PENDING')", (job_id, row["id"], row["kind"]))
            self.start_job(job_id)

    async def wait_idle(self) -> None:
        # A finished task leaves the set only on a later loop pass, and gathering finished tasks never yields.
        while pending := [task for task in self._tasks if not task.done()]:
            await asyncio.gather(*pending, return_exceptions=True)
