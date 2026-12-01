"""Rate limits and the audit log, shared by every API server and worker.

Rate-limit counters live in Redis when REDIS_URL is set (an atomic INCR with a TTL, no
database write on every request), otherwise in Postgres. If Redis is unreachable the
counters fall back to Postgres, so a Redis outage never stops ingestion or login limits."""

import logging
import uuid
from typing import Any

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import SessionLocal
from app.models import AuditLog

log = logging.getLogger(__name__)
_redis: Redis | None = None


def redis_client() -> Redis | None:
    global _redis
    url = get_settings().redis_url
    if url and _redis is None:
        _redis = Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)
    return _redis if url else None

# Fixed-window counters: one row per key, reset when its window has passed.
_HIT = text("""
    INSERT INTO rate_buckets (key, window_start, count) VALUES (:key, now(), 1)
    ON CONFLICT (key) DO UPDATE SET
        count = CASE WHEN rate_buckets.window_start <= now() - make_interval(secs => :window)
                     THEN 1 ELSE rate_buckets.count + 1 END,
        window_start = CASE WHEN rate_buckets.window_start <= now() - make_interval(secs => :window)
                            THEN now() ELSE rate_buckets.window_start END
    RETURNING count
""")
_COUNT = text("""
    SELECT count FROM rate_buckets
     WHERE key = :key AND window_start > now() - make_interval(secs => :window)
""")


async def hit(key: str, window_seconds: float, limit: int) -> bool:
    """Count one use of `key`. False if that goes over `limit` in the current window.
    Runs in its own short transaction so callers never hold the counter's row lock."""
    if r := redis_client():
        try:
            # MULTI/EXEC: start the window with its TTL if it's new, then count this use.
            async with r.pipeline(transaction=True) as p:
                p.set(f"rl:{key}", 0, px=int(window_seconds * 1000), nx=True).incr(f"rl:{key}")
                _, count = await p.execute()
            return count <= limit
        except RedisError as e:
            log.warning("redis unavailable, rate limit falls back to postgres: %s", e)
    async with SessionLocal() as s:
        count = await s.scalar(_HIT, {"key": key, "window": float(window_seconds)})
        await s.commit()
    return count <= limit


async def over(key: str, window_seconds: float, limit: int) -> bool:
    """True if `key` already reached `limit` in the current window (doesn't count a use)."""
    if r := redis_client():
        try:
            return int(await r.get(f"rl:{key}") or 0) >= limit
        except RedisError as e:
            log.warning("redis unavailable, rate limit falls back to postgres: %s", e)
    async with SessionLocal() as s:
        count = await s.scalar(_COUNT, {"key": key, "window": float(window_seconds)})
    return (count or 0) >= limit


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def record(
    session: AsyncSession, request: Request, app_id: uuid.UUID, action: str,
    target: str = "", **details: Any,
) -> None:
    """Add an audit entry to the caller's transaction: it's saved only if the action is."""
    label, user_id = getattr(request.state, "actor", ("system", None))
    session.add(AuditLog(app_id=app_id, actor=label, actor_user_id=user_id, action=action,
                         target=target, details=details or None, ip=client_ip(request)))
