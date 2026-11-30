import asyncio
import json

import httpx
from sqlalchemy import select, text

from app.api.assistant import build_tools
from app.config import get_settings
from app.db import SessionLocal
from app.models import App, Delivery
from app.signing import verify
from app.worker import run_once
from tests.conftest import ADMIN_HEADERS
from tests.test_delivery import URL, add_endpoint, deliveries, make_due, receiver

ORDER = {"event_type": "order.paid", "payload": {"order_id": 7, "amount": 4999}}


def slow_receiver(status: int, calls: list, delay: float = 0.2) -> httpx.AsyncClient:
    """Answers after a delay, so concurrent workers all reach the gate before any result."""
    async def handle(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        await asyncio.sleep(delay)
        return httpx.Response(status)
    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


async def set_sql(sql: str) -> None:
    async with SessionLocal() as s:
        await s.execute(text(sql))
        await s.commit()


# --- filters and templates ----------------------------------------------------------------


async def test_filter_skips_non_matching_events_and_preview_explains(client, auth):
    ep = await add_endpoint(client, auth)
    rules = [{"path": "data.amount", "op": "gte", "value": 1000}]
    assert (await client.patch(f"/v1/endpoints/{ep['id']}", json={"filter": rules}, headers=auth)).status_code == 200
    await client.post("/v1/events", json={"event_type": "order.paid", "payload": {"amount": 500}}, headers=auth)
    await client.post("/v1/events", json={"event_type": "order.paid", "payload": {"amount": 1500}}, headers=auth)
    assert len(await deliveries()) == 1

    small = await client.post(f"/v1/endpoints/{ep['id']}/preview", json={"event_type": "order.paid", "payload": {"amount": 1}}, headers=auth)
    assert small.json()["matches"] is False
    bad = await client.patch(f"/v1/endpoints/{ep['id']}", json={"filter": [{"path": "x", "op": "regex"}]}, headers=auth)
    assert bad.status_code == 422


async def test_template_reshapes_the_body_and_signature_covers_it(client, auth):
    ep = await add_endpoint(client, auth)
    await client.patch(f"/v1/endpoints/{ep['id']}", json={"transform": {"text": "Paid {{data.amount}}", "order": "{{data.order_id}}"}}, headers=auth)
    await client.post("/v1/events", json=ORDER, headers=auth)
    calls: list[httpx.Request] = []
    async with receiver(200, calls=calls) as rc:
        await run_once(rc)
    body = calls[0].content.decode()
    assert json.loads(body) == {"text": "Paid 4999", "order": 7}
    assert verify(ep["secret"], calls[0].headers, body)


# --- secret rotation ------------------------------------------------------------------------


async def test_rotation_signs_with_both_secrets_until_the_overlap_ends(client, auth):
    ep = await add_endpoint(client, auth)
    rotated = (await client.post(f"/v1/endpoints/{ep['id']}/rotate-secret", json={"overlap_hours": 1}, headers=auth)).json()
    old, new = ep["secret"], rotated["secret"]
    assert old != new and rotated["old_secret_expires_at"]

    await client.post("/v1/events", json=ORDER, headers=auth)
    calls: list[httpx.Request] = []
    async with receiver(200, calls=calls) as rc:
        await run_once(rc)
        body = calls[0].content.decode()
        assert len(calls[0].headers["webhook-signature"].split()) == 2
        assert verify(old, calls[0].headers, body) and verify(new, calls[0].headers, body)

        await set_sql("UPDATE endpoints SET old_secret_expires_at = now() - interval '1s'")
        await client.post("/v1/events", json={**ORDER, "payload": {"n": 2}}, headers=auth)
        await run_once(rc)
    body = calls[1].content.decode()
    assert verify(new, calls[1].headers, body) and not verify(old, calls[1].headers, body)


# --- rate limit and circuit breaker -------------------------------------------------------


async def test_rate_limit_holds_back_extra_deliveries_without_spending_attempts(client, auth):
    ep = await add_endpoint(client, auth)
    await client.patch(f"/v1/endpoints/{ep['id']}", json={"rate_limit_per_second": 2}, headers=auth)
    for i in range(6):
        await client.post("/v1/events", json={**ORDER, "payload": {"i": i}}, headers=auth)
    calls: list[httpx.Request] = []
    async with receiver(200, calls=calls) as rc:
        await run_once(rc)
    # 2 per second; a second boundary during the batch could let 2 more through
    assert 2 <= len(calls) <= 4
    waiting = [d for d in await deliveries() if d.status == "pending"]
    assert waiting and all(d.attempts == 0 for d in waiting)


async def test_circuit_opens_then_lets_exactly_one_probe_through(client, auth, monkeypatch):
    monkeypatch.setattr(get_settings(), "circuit_failure_threshold", 2)
    await add_endpoint(client, auth)
    for i in range(3):
        await client.post("/v1/events", json={**ORDER, "payload": {"i": i}}, headers=auth)
    async with receiver(500) as rc:
        await run_once(rc)  # 3 failures: circuit opens
        await make_due()
        assert await run_once(rc) == 0  # open: nothing is even claimed
    health = (await client.get("/v1/endpoints/health", headers=auth)).json()[0]
    assert health["circuit_open_until"] and health["consecutive_failures"] == 3

    await set_sql("UPDATE endpoints SET circuit_open_until = now() - interval '1s'")  # cooldown over
    await make_due()
    calls: list[httpx.Request] = []
    async with slow_receiver(200, calls) as rc:
        await run_once(rc)
    assert len(calls) == 1  # one probe; the others wait
    assert sorted(d.attempts for d in await deliveries()) == [1, 1, 2]  # waiting cost nothing

    health = (await client.get("/v1/endpoints/health", headers=auth)).json()[0]
    assert health["circuit_open_until"] is None and health["consecutive_failures"] == 0
    await make_due()
    async with receiver(200) as rc:
        await run_once(rc)
    assert {d.status for d in await deliveries()} == {"delivered"}


async def test_reset_circuit_and_pause(client, auth):
    ep = await add_endpoint(client, auth)
    await set_sql("UPDATE endpoints SET circuit_open_until = now() + interval '1h', consecutive_failures = 50")
    out = (await client.patch(f"/v1/endpoints/{ep['id']}", json={"reset_circuit": True, "status": "paused"}, headers=auth)).json()
    assert out["circuit_open_until"] is None and out["consecutive_failures"] == 0
    await client.post("/v1/events", json=ORDER, headers=auth)
    assert await deliveries() == []  # paused endpoints get nothing new


# --- the bundled test server is the only private address allowed ---------------------------


async def test_demo_receiver_exemption_is_exact(client, auth, monkeypatch):
    monkeypatch.setattr(get_settings(), "demo_receiver_url", "http://receiver:9000/webhook")
    ok = await client.post("/v1/endpoints", json={"url": "http://receiver:9000/webhook/abcDEF_123"}, headers=auth)
    assert ok.status_code == 201
    for bad in ["http://receiver:9000/webhook/../admin", "http://receiver:9000/other/abcdefgh1",
                "http://receiver:9000/webhook/abc", "http://receiver:9000/webhook/abcdefgh1?x=1"]:
        resp = await client.post("/v1/endpoints", json={"url": bad}, headers=auth)
        assert resp.status_code == 422, bad


# --- AI assistant ---------------------------------------------------------------------------


async def test_assistant_is_off_without_a_key(client, auth):
    assert (await client.get("/v1/assistant/status")).json() == {"enabled": False}
    resp = await client.post("/v1/assistant", json={"messages": [{"role": "user", "content": "why?"}]}, headers=auth)
    assert resp.status_code == 503
    bad = await client.post("/v1/assistant", json={"messages": [{"role": "assistant", "content": "hi"}]}, headers=auth)
    assert bad.status_code == 422
    assert (await client.get("/v1/config")).json()["assistant_enabled"] is False


async def test_assistant_tools_only_see_the_callers_organization(client, auth):
    await add_endpoint(client, auth)
    await client.post("/v1/events", json=ORDER, headers=auth)
    await client.post("/v1/apps", json={"name": "Other"}, headers=ADMIN_HEADERS)
    async with SessionLocal() as s:
        mine = await s.scalar(select(App).where(App.name == "Test shop"))
        other = await s.scalar(select(App).where(App.name == "Other"))
        [d] = list(await s.scalars(select(Delivery)))

    def tools(app):
        return {t.name: t.func for t in build_tools(app)}

    assert len(json.loads(await tools(mine)["find_deliveries"]())) == 1
    assert json.loads(await tools(other)["find_deliveries"]()) == []
    assert "No delivery" in await tools(other)["delivery_attempts"](str(d.id))
    assert json.loads(await tools(mine)["delivery_attempts"](str(d.id)))["event_type"] == "order.paid"
    overview = json.loads(await tools(mine)["overview"]())
    assert overview["stats"]["events"] == 1 and overview["endpoints"][0]["url"] == URL
