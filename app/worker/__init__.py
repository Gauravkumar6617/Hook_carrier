"""Delivery worker: claim due deliveries, sign, send, record the attempt, reschedule.

Run any number of these (`docker compose up --scale worker=3`). They coordinate only
through Postgres: FOR UPDATE SKIP LOCKED hands each delivery to exactly one worker,
and the claim pushes next_attempt_at forward by a lease. If a worker dies mid-send,
the lease expires and another worker picks the delivery up. Nothing is lost.
"""

import asyncio
import json
import logging
import random
import time
import uuid
from datetime import timedelta

import httpx
from sqlalchemy import func, select, text, update

from app.config import get_settings
from app.db import SessionLocal
from app.models import Attempt, Delivery, Endpoint, Event
from app.security import UnsafeDestination, check_destination
from app.signing import sign

log = logging.getLogger("worker")

CLAIM = text("""
    UPDATE deliveries
       SET attempts = attempts + 1,
           next_attempt_at = now() + make_interval(secs => :lease),
           updated_at = now()
     WHERE id IN (SELECT id FROM deliveries
                   WHERE status = 'pending' AND next_attempt_at <= now()
                   ORDER BY next_attempt_at
                   LIMIT :batch
                   FOR UPDATE SKIP LOCKED)
 RETURNING id, attempts
""")


def backoff_seconds(attempt: int) -> float:
    """Exponential backoff with jitter, so failed receivers aren't hit by a synchronized herd."""
    ceiling = min(3600.0, get_settings().retry_base_seconds * 2 ** (attempt - 1))
    return ceiling / 2 + random.uniform(0, ceiling / 2)


async def claim() -> list[tuple[uuid.UUID, int]]:
    s = get_settings()
    async with SessionLocal() as session:
        rows = (
            await session.execute(
                CLAIM, {"lease": float(s.lease_seconds), "batch": s.worker_batch_size}
            )
        ).all()
        await session.commit()
    return [(r.id, r.attempts) for r in rows]


async def deliver(client: httpx.AsyncClient, delivery_id: uuid.UUID, attempt: int) -> bool:
    async with SessionLocal() as session:
        event, endpoint = (
            await session.execute(
                select(Event, Endpoint)
                .join(Delivery, Delivery.event_id == Event.id)
                .join(Endpoint, Endpoint.id == Delivery.endpoint_id)
                .where(Delivery.id == delivery_id)
            )
        ).one()

    body = json.dumps(
        {
            "type": event.event_type,
            "timestamp": event.created_at.isoformat(),
            "data": event.payload,
        },
        separators=(",", ":"),
    )
    msg_id = str(event.id)  # same on every retry, so receivers can dedupe
    ts = int(time.time())
    headers = {
        "content-type": "application/json",
        "user-agent": "Hook_carrier/0.2",
        "webhook-id": msg_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": sign(endpoint.secret, msg_id, ts, body),
    }

    status_code: int | None = None
    error: str | None = None
    started = time.perf_counter()
    try:
        await check_destination(endpoint.url)  # re-checked: DNS may have changed since creation
        resp = await client.post(endpoint.url, content=body, headers=headers)
        status_code = resp.status_code
        if not 200 <= status_code < 300:
            error = f"HTTP {status_code}"
    except UnsafeDestination as e:
        error = f"Blocked: {e}"
    except httpx.HTTPError as e:
        error = f"{type(e).__name__}: {e}".rstrip(": ")
    duration_ms = int((time.perf_counter() - started) * 1000)

    values: dict = {"last_status_code": status_code, "last_error": error, "updated_at": func.now()}
    if error is None:
        values["status"] = "delivered"
    elif attempt >= get_settings().max_attempts:
        values["status"] = "failed"  # dead-letter queue
    else:
        values["next_attempt_at"] = func.now() + timedelta(seconds=backoff_seconds(attempt))

    async with SessionLocal() as session:
        session.add(
            Attempt(
                delivery_id=delivery_id,
                status_code=status_code,
                error=error,
                duration_ms=duration_ms,
            )
        )
        # Guarded by `attempts`: if our lease expired and another worker re-claimed the
        # delivery, this stale result must not overwrite the newer one.
        await session.execute(
            update(Delivery)
            .where(
                Delivery.id == delivery_id,
                Delivery.attempts == attempt,
                Delivery.status == "pending",
            )
            .values(**values)
        )
        await session.commit()

    log.info(
        "delivery=%s attempt=%d %s %dms",
        delivery_id, attempt, error or f"HTTP {status_code}", duration_ms,
    )
    return error is None


async def run_once(client: httpx.AsyncClient) -> int:
    """Claim one batch and deliver it concurrently. Returns how many were claimed."""
    claimed = await claim()
    # ponytail: batch waits for its slowest send; switch to a semaphore-fed stream if
    # one slow receiver starts holding up others.
    results = await asyncio.gather(
        *(deliver(client, d, a) for d, a in claimed), return_exceptions=True
    )
    for r in results:
        if isinstance(r, Exception):
            log.error("delivery crashed; its lease will expire and it will be retried",
                          exc_info=r)
    return len(claimed)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    timeout = get_settings().request_timeout_seconds
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        log.info("worker started")
        while True:
            try:
                if not await run_once(client):
                    await asyncio.sleep(0.5)
            except Exception:
                log.exception("worker loop error; retrying in 2s")
                await asyncio.sleep(2)
