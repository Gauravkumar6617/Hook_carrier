import asyncio

from sqlalchemy import func, select

from app.db import SessionLocal
from app.models import ApiKey, Event
from tests.conftest import ADMIN_HEADERS

EVENT = {"event_type": "order.paid", "payload": {"order_id": 123, "amount": 4999}}


async def count_events() -> int:
    async with SessionLocal() as s:
        return await s.scalar(select(func.count()).select_from(Event))


# --- apps and auth ---------------------------------------------------------


async def test_create_app_requires_admin_token(client):
    resp = await client.post("/v1/apps", json={"name": "x"})
    assert resp.status_code == 401
    wrong = {"Authorization": "Bearer nope"}
    resp = await client.post("/v1/apps", json={"name": "x"}, headers=wrong)
    assert resp.status_code == 403


async def test_api_key_is_stored_hashed(client):
    resp = await client.post("/v1/apps", json={"name": "Shop"}, headers=ADMIN_HEADERS)
    key = resp.json()["api_key"]
    async with SessionLocal() as s:
        row = await s.scalar(select(ApiKey))
    assert key.startswith("hc_live_")
    assert row.key_hash != key and len(row.key_hash) == 64 and row.prefix == key[:12]


async def test_events_require_valid_api_key(client):
    assert (await client.post("/v1/events", json=EVENT)).status_code == 401
    bad = {"Authorization": "Bearer hf_live_wrong"}
    assert (await client.post("/v1/events", json=EVENT, headers=bad)).status_code == 401


# --- ingestion ---------------------------------------------------------------


async def test_post_event_is_stored(client, auth):
    resp = await client.post("/v1/events", json=EVENT, headers=auth)
    assert resp.status_code == 202
    body = resp.json()
    assert body["event_type"] == "order.paid"
    assert body["payload"] == EVENT["payload"]

    got = await client.get(f"/v1/events/{body['id']}", headers=auth)
    assert got.status_code == 200 and got.json()["id"] == body["id"]
    assert await count_events() == 1


async def test_same_idempotency_key_returns_original_event(client, auth):
    headers = {**auth, "Idempotency-Key": "order-123-paid"}
    first = await client.post("/v1/events", json=EVENT, headers=headers)
    second = await client.post("/v1/events", json=EVENT, headers=headers)

    assert first.status_code == second.status_code == 202
    assert first.json()["id"] == second.json()["id"]
    assert second.headers.get("Idempotent-Replayed") == "true"
    assert await count_events() == 1


async def test_concurrent_duplicates_create_one_event(client, auth):
    """The race condition test: 20 parallel retries with one key -> one event."""
    headers = {**auth, "Idempotency-Key": "burst-1"}
    responses = await asyncio.gather(
        *[client.post("/v1/events", json=EVENT, headers=headers) for _ in range(20)]
    )
    assert {r.status_code for r in responses} == {202}
    assert len({r.json()["id"] for r in responses}) == 1
    assert await count_events() == 1


async def test_reused_key_with_different_body_is_rejected(client, auth):
    headers = {**auth, "Idempotency-Key": "k1"}
    await client.post("/v1/events", json=EVENT, headers=headers)
    other = {"event_type": "order.refunded", "payload": {"order_id": 123}}
    resp = await client.post("/v1/events", json=other, headers=headers)
    assert resp.status_code == 409


async def test_events_without_key_are_never_deduplicated(client, auth):
    await client.post("/v1/events", json=EVENT, headers=auth)
    await client.post("/v1/events", json=EVENT, headers=auth)
    assert await count_events() == 2


async def test_tenants_cannot_read_each_others_events(client, auth):
    event_id = (await client.post("/v1/events", json=EVENT, headers=auth)).json()["id"]
    other = await client.post("/v1/apps", json={"name": "Other"}, headers=ADMIN_HEADERS)
    other_auth = {"Authorization": f"Bearer {other.json()['api_key']}"}
    assert (await client.get(f"/v1/events/{event_id}", headers=other_auth)).status_code == 404


async def test_same_key_is_independent_per_tenant(client, auth):
    other = await client.post("/v1/apps", json={"name": "Other"}, headers=ADMIN_HEADERS)
    other_auth = {"Authorization": f"Bearer {other.json()['api_key']}"}
    a = await client.post("/v1/events", json=EVENT, headers={**auth, "Idempotency-Key": "k"})
    b = await client.post("/v1/events", json=EVENT, headers={**other_auth, "Idempotency-Key": "k"})
    assert a.json()["id"] != b.json()["id"]


# --- validation and limits -----------------------------------------------------


async def test_invalid_event_type_is_rejected(client, auth):
    resp = await client.post(
        "/v1/events", json={"event_type": "bad type!", "payload": {}}, headers=auth
    )
    assert resp.status_code == 422


async def test_oversized_payload_is_rejected(client, auth):
    big = {"event_type": "x", "payload": {"blob": "a" * 2000}}  # limit is 1024 in tests
    resp = await client.post("/v1/events", json=big, headers=auth)
    assert resp.status_code == 413


async def test_health_endpoints(client):
    assert (await client.get("/healthz")).json() == {"status": "ok"}
    assert (await client.get("/readyz")).json() == {"status": "ready"}


async def test_every_dashboard_page_serves_the_app(client):
    for path in ["/", "/home", "/dashboard", "/guide", "/login", "/signup", "/deliveries", "/settings"]:
        resp = await client.get(path)
        assert resp.status_code == 200 and "<title>" in resp.text, path
