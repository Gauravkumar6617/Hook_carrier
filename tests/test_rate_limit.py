import asyncio

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select, text

from app import guards
from app.config import get_settings
from app.db import SessionLocal
from app.guards import hit, over


async def postgres_buckets() -> int:
    async with SessionLocal() as s:
        return await s.scalar(select(func.count()).select_from(text("rate_buckets")))


@pytest.mark.skipif(not get_settings().redis_url, reason="REDIS_URL not set")
async def test_redis_counts_window_and_skips_postgres():
    assert await hit("t", 0.3, 2) and await hit("t", 0.3, 2)
    assert not await hit("t", 0.3, 2)  # third use in the window: over the limit
    assert await over("t", 0.3, 2)
    assert await postgres_buckets() == 0  # counted in Redis, not the database
    await asyncio.sleep(0.4)  # TTL expired: a fresh window
    assert await hit("t", 0.3, 2)


async def test_redis_down_falls_back_to_postgres(monkeypatch):
    monkeypatch.setattr(get_settings(), "redis_url", "redis://127.0.0.1:1/0")
    monkeypatch.setattr(guards, "_redis", Redis.from_url("redis://127.0.0.1:1/0"))
    assert await hit("t", 60, 1)
    assert not await hit("t", 60, 1)  # still enforced, by Postgres
    assert await over("t", 60, 1)
    assert await postgres_buckets() == 1
