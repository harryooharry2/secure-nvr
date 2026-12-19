"""Delivers versioned outbox events to the NVR over mTLS, strictly in version order.

A failed delivery blocks later versions (the NVR applies events in order) and is retried
with exponential backoff. The NVR's answer APPLIED, DUPLICATE or RESYNCED acknowledges it.
A revocation stays REVOKING until the NVR reports it applied; if that report is lost, the
acknowledged event is pushed again every RECONFIRM_MS and the NVR re-reports completion.
"""

from __future__ import annotations

import asyncio
import json
import logging

import aiohttp

from nvrproto.tlsclient import PeerIdentityError, TlsClient

from .registry import Registry, now_ms

log = logging.getLogger("security.outbox")

ACK_STATUSES = ("APPLIED", "DUPLICATE", "RESYNCED")
BASE_BACKOFF_MS = 500
MAX_BACKOFF_MS = 30_000
RECONFIRM_MS = 10_000
IDLE_POLL_S = 1.0


def backoff_ms(attempts: int) -> int:
    return min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * 2 ** min(attempts, 16))


class OutboxDispatcher:
    def __init__(self, registry: Registry, client: TlsClient, nvr_url: str) -> None:
        self.registry = registry
        self.client = client
        self.nvr_url = nvr_url.rstrip("/")
        self._wake = asyncio.Event()

    def kick(self) -> None:
        self._wake.set()

    async def deliver(self, event: dict) -> bool:
        body = {"eventId": event["event_id"], "nvrId": event["nvr_id"], "version": event["version"],
                "kind": event["kind"], "payload": json.loads(event["payload"]), "effectiveAt": event["effective_at"]}
        error: str
        try:
            status, reply = await self.client.request("POST", f"{self.nvr_url}/v1/internal/grant-events", body,
                                                      timeout_s=5.0)
            if status == 200 and isinstance(reply, dict) and reply.get("eventId") == event["event_id"] \
                    and reply.get("status") in ACK_STATUSES:
                self.registry.record_delivery(event["event_id"], reply["status"], None, now_ms() + RECONFIRM_MS)
                log.info("outbox %s v%d delivered (%s)", event["kind"], event["version"], reply["status"])
                return True
            error = f"HTTP {status}: {(reply or {}).get('code', 'unexpected reply') if isinstance(reply, dict) else ''}"
        except PeerIdentityError as exc:
            error = str(exc)
        except (aiohttp.ClientError, OSError, TimeoutError) as exc:
            error = f"{type(exc).__name__}: NVR unreachable"
        self.registry.record_delivery(event["event_id"], None, error, now_ms() + backoff_ms(event["attempts"]))
        return False

    async def run_once(self) -> int:
        delivered = 0
        nvr_id = self.registry.config.nvr_id
        for event in self.registry.pending_events(nvr_id):
            if (event["next_attempt_ms"] or 0) > now_ms():
                return delivered
            if not await self.deliver(event):
                return delivered
            delivered += 1
        for event in self.registry.unconfirmed_revocations(nvr_id, now_ms()):
            log.info("outbox GRANT v%d: revocation not reported applied, re-confirming", event["version"])
            if not await self.deliver(event):
                break
        return delivered

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await self.run_once()
            except Exception:  # keep dispatching; the failure is visible in the audit/outbox view
                log.exception("outbox dispatch failed")
            self._wake.clear()
            waiters = [asyncio.create_task(self._wake.wait()), asyncio.create_task(stop.wait())]
            await asyncio.wait(waiters, timeout=IDLE_POLL_S, return_when=asyncio.FIRST_COMPLETED)
            for waiter in waiters:
                waiter.cancel()
