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
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

import httpx
from sqlalchemy import func, select, text, update

from app.config import get_settings
from app.crypto import decrypt
from app.db import SessionLocal
from app.models import Attempt, Delivery, Endpoint, Event
from app.rules import envelope, render
from app.security import UnsafeDestination, check_destination
from app.signing import sign

log = logging.getLogger("worker")

CLAIM = text("""
    UPDATE deliveries
       SET attempts = attempts + 1,
           next_attempt_at = now() + make_interval(secs => :lease),
           updated_at = now()
     WHERE id IN (SELECT d.id FROM deliveries d
                   WHERE d.status = 'pending' AND d.next_attempt_at <= now()
                     -- skip endpoints whose circuit is open: no point claiming those
                     AND NOT EXISTS (SELECT 1 FROM endpoints e WHERE e.id = d.endpoint_id
                                        AND e.circuit_open_until > now())
                   ORDER BY d.next_attempt_at
                   LIMIT :batch
                   FOR UPDATE SKIP LOCKED)
 RETURNING id, attempts
""")


# One atomic statement decides whether this delivery may be sent right now, for every
# worker at once: the circuit must be closed (or half-open, and then only one probe gets
# through), and the endpoint must be under its per-second rate limit.
GATE = text("""
    UPDATE endpoints SET
           circuit_open_until = CASE WHEN circuit_open_until IS NOT NULL
                                     THEN now() + make_interval(secs => :cooldown) END,
           rl_count = CASE WHEN rl_window = date_trunc('second', now())
                           THEN rl_count + 1 ELSE 1 END,
           rl_window = date_trunc('second', now())
     WHERE id = :endpoint_id
       AND (circuit_open_until IS NULL OR circuit_open_until <= now())
       AND (rate_limit_per_second IS NULL
            OR rl_window IS DISTINCT FROM date_trunc('second', now())
            OR rl_count < rate_limit_per_second)
 RETURNING circuit_open_until IS NOT NULL AS probing
""")

# Not allowed now: hand the delivery back without spending an attempt.
DEFER = text("""
    UPDATE deliveries d
       SET attempts = d.attempts - 1, updated_at = now(),
           next_attempt_at = CASE WHEN e.circuit_open_until > now() THEN e.circuit_open_until
                                  ELSE date_trunc('second', now()) + interval '1 second' END
      FROM endpoints e
     WHERE d.id = :delivery_id AND e.id = d.endpoint_id
       AND d.attempts = :attempt AND d.status = 'pending'
""")

HEALTH = text("""
    UPDATE endpoints SET
           consecutive_failures = CASE WHEN :ok THEN 0 ELSE consecutive_failures + 1 END,
           circuit_open_until = CASE
               WHEN :ok THEN NULL
               WHEN consecutive_failures + 1 >= :threshold
                    THEN now() + make_interval(secs => :cooldown)
               ELSE circuit_open_until END
     WHERE id = :endpoint_id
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

    s = get_settings()
    async with SessionLocal() as session:
        allowed = (
            await session.execute(GATE, {"endpoint_id": endpoint.id,
                                         "cooldown": float(s.circuit_cooldown_seconds)})
        ).first()
        if allowed is None:  # circuit open, or over the rate limit
            await session.execute(DEFER, {"delivery_id": delivery_id, "attempt": attempt})
        await session.commit()
    if allowed is None:
        return False

    env = envelope(event.event_type, event.created_at.isoformat(), event.payload)
    payload = env if endpoint.transform is None else render(endpoint.transform, env)
    body = json.dumps(payload, separators=(",", ":"))
    msg_id = str(event.id)  # same on every retry, so receivers can dedupe
    ts = int(time.time())
    signature = sign(decrypt(endpoint.secret), msg_id, ts, body)
    if endpoint.old_secret and endpoint.old_secret_expires_at and \
            endpoint.old_secret_expires_at > datetime.now(UTC):
        # Rotation overlap: receivers still on the old secret keep verifying.
        signature += " " + sign(decrypt(endpoint.old_secret), msg_id, ts, body)
    headers = {
        "content-type": "application/json",
        "user-agent": "Hook_carrier/0.4",
        "webhook-id": msg_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": signature,
    }

    status_code: int | None = None
    error: str | None = None
    started = time.perf_counter()
    try:
        # Re-checked before every send (DNS may have changed), then pinned: we connect to
        # the IP that passed the check, so DNS can't be swapped in between (rebinding).
        url, extensions = endpoint.url, {}
        pinned = await check_destination(endpoint.url)
        if pinned:
            parts = urlsplit(endpoint.url)
            host = f"[{pinned}]" if ":" in pinned else pinned
            url = urlunsplit(parts._replace(netloc=host + (f":{parts.port}" if parts.port else "")))
            headers["host"] = parts.netloc
            if parts.scheme == "https":
                extensions["sni_hostname"] = parts.hostname  # TLS still checks the real name
        resp = await client.post(url, content=body, headers=headers, extensions=extensions)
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
    elif attempt >= s.max_attempts:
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
        await session.execute(HEALTH, {
            "ok": error is None, "endpoint_id": endpoint.id,
            "threshold": s.circuit_failure_threshold, "cooldown": float(s.circuit_cooldown_seconds),
        })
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


# Housekeeping: keep data only as long as it's needed. Safe to run on every worker at once.
HOUSEKEEPING = [
    # Old events go, with their deliveries and attempts, unless something is still pending.
    """DELETE FROM events e WHERE e.created_at < now() - make_interval(days => :retention)
         AND NOT EXISTS (SELECT 1 FROM deliveries d
                          WHERE d.event_id = e.id AND d.status = 'pending')""",
    "DELETE FROM audit_log WHERE created_at < now() - make_interval(days => :audit_retention)",
    "DELETE FROM sessions WHERE expires_at < now()",
    "DELETE FROM email_tokens WHERE expires_at < now() - interval '1 day'",
    "DELETE FROM invites WHERE expires_at < now() - interval '30 days'",
    "DELETE FROM rate_buckets WHERE window_start < now() - interval '1 day'",
]
HOUSEKEEPING_EVERY = 600  # seconds


async def housekeeping() -> None:
    s = get_settings()
    params = {"retention": s.retention_days, "audit_retention": s.audit_retention_days}
    async with SessionLocal() as session:
        for sql in HOUSEKEEPING:
            await session.execute(text(sql), params)
        await session.commit()
    log.info("housekeeping done")


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    timeout = get_settings().request_timeout_seconds
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        log.info("worker started")
        last_housekeeping = 0.0
        while True:
            try:
                if time.monotonic() - last_housekeeping > HOUSEKEEPING_EVERY:
                    last_housekeeping = time.monotonic()
                    await housekeeping()
                if not await run_once(client):
                    await asyncio.sleep(0.5)
            except Exception:
                log.exception("worker loop error; retrying in 2s")
                await asyncio.sleep(2)
