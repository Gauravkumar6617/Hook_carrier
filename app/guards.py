"""Rate limits and the audit log, both kept in Postgres so every API server and worker
shares them and they survive restarts."""

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import SessionLocal
from app.models import AuditLog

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
    async with SessionLocal() as s:
        count = await s.scalar(_HIT, {"key": key, "window": float(window_seconds)})
        await s.commit()
    return count <= limit


async def over(key: str, window_seconds: float, limit: int) -> bool:
    """True if `key` already reached `limit` in the current window (doesn't count a use)."""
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
