import asyncio
import json

import httpx
from sqlalchemy import func, select, text

from app.config import get_settings
from app.db import SessionLocal
from app.models import Attempt, Delivery
from app.signing import generate_secret, sign, verify
from app.worker import claim, run_once

EVENT = {"event_type": "order.paid", "payload": {"order_id": 7}}
URL = "https://1.1.1.1/hook"  # public IP literal: passes the SSRF check without DNS


async def deliveries() -> list[Delivery]:
    async with SessionLocal() as s:
        return list(await s.scalars(select(Delivery)))


async def make_due() -> None:
    """Skip the backoff wait / lease expiry."""
    async with SessionLocal() as s:
        await s.execute(text("UPDATE deliveries SET next_attempt_at = now() - interval '1s'"))
        await s.commit()


def receiver(*statuses: int, calls: list | None = None) -> httpx.AsyncClient:
    """Mock receiver answering with the given statuses in order (last one repeats)."""
    seq = list(statuses)

    def handle(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request)
        return httpx.Response(seq.pop(0) if len(seq) > 1 else seq[0])

    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


async def add_endpoint(client, auth, url=URL, types=("*",)) -> dict:
    resp = await client.post(
        "/v1/endpoints", json={"url": url, "event_types": list(types)}, headers=auth
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


# --- signing ------------------------------------------------------------------


def test_signature_roundtrip_and_tamper_and_replay():
    secret = generate_secret()
    body = '{"type":"order.paid"}'
    headers = {"webhook-id": "msg_1", "webhook-timestamp": "1000",
               "webhook-signature": sign(secret, "msg_1", 1000, body)}
    assert verify(secret, headers, body, now=1000)
    assert not verify(secret, headers, body + " ", now=1000)  # tampered body
    assert not verify(generate_secret(), headers, body, now=1000)  # wrong secret
    assert not verify(secret, headers, body, now=1000 + 301)  # replayed too late
    assert not verify(secret, {}, body)


# --- endpoints + SSRF -------------------------------------------------------------


async def test_endpoint_urls_must_be_public_https(client, auth):
    for bad in ["http://1.1.1.1/hook", "https://127.0.0.1/x", "https://10.0.0.5/x",
                "https://169.254.169.254/latest/meta-data", "ftp://1.1.1.1/"]:
        resp = await client.post("/v1/endpoints", json={"url": bad}, headers=auth)
        assert resp.status_code == 422, bad
    created = await add_endpoint(client, auth)
    assert created["secret"].startswith("whsec_")
    listed = (await client.get("/v1/endpoints", headers=auth)).json()
    assert [e["id"] for e in listed] == [created["id"]] and "secret" not in listed[0]


async def test_event_fans_out_to_matching_endpoints_only(client, auth):
    await add_endpoint(client, auth, types=["order.paid"])
    await add_endpoint(client, auth, url="https://1.0.0.1/hook", types=["user.created"])
    await add_endpoint(client, auth, url="https://8.8.8.8/hook", types=["*"])
    headers = {**auth, "Idempotency-Key": "k"}
    await client.post("/v1/events", json=EVENT, headers=headers)
    await client.post("/v1/events", json=EVENT, headers=headers)  # replay: no new deliveries
    assert len(await deliveries()) == 2


# --- worker ---------------------------------------------------------------------


async def test_delivers_signed_webhook(client, auth):
    secret = (await add_endpoint(client, auth))["secret"]
    event = (await client.post("/v1/events", json=EVENT, headers=auth)).json()
    calls: list[httpx.Request] = []
    async with receiver(200, calls=calls) as rc:
        assert await run_once(rc) == 1

    req = calls[0]
    body = req.content.decode()
    assert req.headers["webhook-id"] == event["id"]
    assert verify(secret, req.headers, body)
    assert json.loads(body)["data"] == EVENT["payload"]
    [d] = await deliveries()
    assert (d.status, d.attempts, d.last_status_code) == ("delivered", 1, 200)


async def test_retries_then_succeeds(client, auth):
    await add_endpoint(client, auth)
    await client.post("/v1/events", json=EVENT, headers=auth)
    async with receiver(500, 503, 200) as rc:
        await run_once(rc)
        [d] = await deliveries()
        assert d.status == "pending" and d.last_error == "HTTP 500"
        assert await run_once(rc) == 0  # backing off: not due yet
        for _ in range(2):
            await make_due()
            await run_once(rc)
    [d] = await deliveries()
    assert (d.status, d.attempts) == ("delivered", 3)
    async with SessionLocal() as s:
        assert await s.scalar(select(func.count()).select_from(Attempt)) == 3


async def test_dead_letter_after_max_attempts_and_replay(client, auth, monkeypatch):
    monkeypatch.setattr(get_settings(), "max_attempts", 2)
    await add_endpoint(client, auth)
    await client.post("/v1/events", json=EVENT, headers=auth)
    async with receiver(500) as rc:
        await run_once(rc)
        await make_due()
        await run_once(rc)
    [d] = await deliveries()
    assert d.status == "failed"

    failed = (await client.get("/v1/deliveries?status=failed", headers=auth)).json()
    assert [x["id"] for x in failed] == [str(d.id)]
    assert (await client.post(f"/v1/deliveries/{d.id}/retry", headers=auth)).status_code == 202
    assert (await client.post(f"/v1/deliveries/{d.id}/retry", headers=auth)).status_code == 409
    async with receiver(200) as rc:
        await run_once(rc)
    [d] = await deliveries()
    assert d.status == "delivered"


async def test_crashed_worker_lease_expires_and_delivery_is_not_lost(client, auth):
    await add_endpoint(client, auth)
    await client.post("/v1/events", json=EVENT, headers=auth)
    assert len(await claim()) == 1  # worker claims... then dies before sending
    async with receiver(200) as rc:
        assert await run_once(rc) == 0  # still leased to the dead worker
        await make_due()  # lease expires
        assert await run_once(rc) == 1
    [d] = await deliveries()
    assert (d.status, d.attempts) == ("delivered", 2)


async def test_concurrent_workers_never_double_send(client, auth):
    await add_endpoint(client, auth)
    for i in range(30):
        await client.post("/v1/events", json={**EVENT, "payload": {"i": i}}, headers=auth)
    calls: list[httpx.Request] = []
    async with receiver(200, calls=calls) as rc:
        while sum(await asyncio.gather(*(run_once(rc) for _ in range(4)))):
            pass
    ids = [r.headers["webhook-id"] for r in calls]
    assert len(ids) == len(set(ids)) == 30
    assert {d.status for d in await deliveries()} == {"delivered"}


async def test_stats_and_tenant_isolation(client, auth):
    await add_endpoint(client, auth)
    await client.post("/v1/events", json=EVENT, headers=auth)
    async with receiver(200) as rc:
        await run_once(rc)
    s = (await client.get("/v1/stats", headers=auth)).json()
    assert (s["events"], s["delivered"], s["attempts_last_minute"]) == (1, 1, 1)

    from tests.conftest import ADMIN_HEADERS
    other = await client.post("/v1/apps", json={"name": "Other"}, headers=ADMIN_HEADERS)
    other_auth = {"Authorization": f"Bearer {other.json()['api_key']}"}
    [d] = await deliveries()
    assert (await client.get("/v1/deliveries", headers=other_auth)).json() == []
    assert (await client.get(f"/v1/deliveries/{d.id}", headers=other_auth)).status_code == 404


# --- explorer, resend, metrics, health ------------------------------------------------


async def test_event_search_with_delivery_counts(client, auth):
    await add_endpoint(client, auth)
    await client.post("/v1/events", json=EVENT, headers=auth)
    await client.post("/v1/events", json={"event_type": "user.created",
                                          "payload": {"email": "ada@example.com"}}, headers=auth)
    rows = (await client.get("/v1/events", headers=auth)).json()
    assert [r["event_type"] for r in rows] == ["user.created", "order.paid"]
    assert rows[0]["pending"] == 1 and rows[0]["delivered"] == 0
    by_payload = (await client.get("/v1/events?q=ada@", headers=auth)).json()
    assert [r["event_type"] for r in by_payload] == ["user.created"]
    older = (await client.get(f"/v1/events?before={rows[0]['created_at']}", headers=auth)).json()
    assert [r["event_type"] for r in older] == ["order.paid"]


async def test_resend_requeues_and_reaches_new_endpoints(client, auth):
    await add_endpoint(client, auth)
    event = (await client.post("/v1/events", json=EVENT, headers=auth)).json()
    async with receiver(200) as rc:
        await run_once(rc)
    await add_endpoint(client, auth, url="https://8.8.8.8/hook")  # added after the event
    resp = await client.post(f"/v1/events/{event['id']}/resend", headers=auth)
    assert resp.json() == {"queued": 2}
    ds = (await client.get(f"/v1/deliveries?event_id={event['id']}", headers=auth)).json()
    assert sorted((d["status"], d["attempts"]) for d in ds) == [("pending", 0), ("pending", 0)]


async def test_metrics_and_endpoint_health(client, auth):
    ep = await add_endpoint(client, auth)
    for _ in range(2):
        await client.post("/v1/events", json=EVENT, headers=auth)
    async with receiver(500, 200) as rc:
        await run_once(rc)
    buckets = (await client.get("/v1/metrics", headers=auth)).json()
    assert sum(b["delivered"] for b in buckets) == 1 and sum(b["failed"] for b in buckets) == 1
    assert buckets[-1]["p95_ms"] is not None
    feed = (await client.get("/v1/attempts", headers=auth)).json()
    assert sorted(a["error"] or "ok" for a in feed) == ["HTTP 500", "ok"]
    after = (await client.get(f"/v1/attempts?after={feed[0]['created_at']}", headers=auth)).json()
    assert after == []
    [h] = (await client.get("/v1/endpoints/health", headers=auth)).json()
    assert (h["id"], h["attempts"], h["successes"]) == (ep["id"], 2, 1)
