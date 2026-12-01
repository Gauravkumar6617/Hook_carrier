"""Tests run against a real PostgreSQL database, migrated with Alembic.

Set TEST_DATABASE_URL to point at an empty database, e.g.
postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge_test
"""

import os
import subprocess
import sys

TEST_DB = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge_test",
)
# Must be set before the app (and its engine) is imported.
os.environ["DATABASE_URL"] = TEST_DB
os.environ["ADMIN_TOKEN"] = "test-admin-token"
os.environ["ENCRYPTION_KEY"] = "test-only-encryption-key"
os.environ["MAX_PAYLOAD_BYTES"] = "1024"

import pytest  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.db import engine  # noqa: E402
from app.guards import redis_client  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402

get_settings.cache_clear()

ADMIN_HEADERS = {"Authorization": "Bearer test-admin-token"}


@pytest.fixture(scope="session", autouse=True)
def migrate_database():
    """Apply migrations once, so the tests also prove the migration works."""
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        check=True,
        env={**os.environ, "DATABASE_URL": TEST_DB},
    )


@pytest.fixture(autouse=True)
async def clean_tables():
    yield
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE audit_log, api_keys, rate_buckets, email_tokens, invites, sessions, memberships, users, attempts, deliveries, events, endpoints, apps CASCADE"))
    if r := redis_client():
        await r.flushdb()


@pytest.fixture
async def client():
    transport = ASGITransport(app=fastapi_app)
    async with AsyncClient(transport=transport, base_url="https://test") as c:
        yield c


@pytest.fixture
async def api_key(client) -> str:
    resp = await client.post("/v1/apps", json={"name": "Test shop"}, headers=ADMIN_HEADERS)
    assert resp.status_code == 201
    return resp.json()["api_key"]


@pytest.fixture
def auth(api_key) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}
