import base64
import hashlib
import hmac
import json
import time

from sqlalchemy import func, select

from app.db import SessionLocal
from app.models import Delivery, Event
from app.signing import verify, verify_2c2p, verify_hmac, verify_stripe
from app.worker import run_once
from tests.test_delivery import add_endpoint, receiver

STRIPE_SECRET = "whsec_test_stripe"
STRIPE_EVENT = {"id": "evt_1", "type": "payment_intent.succeeded", "data": {"amount": 500}}


def stripe_headers(body: bytes, secret: str = STRIPE_SECRET, ts: int | None = None) -> dict:
    ts = ts or int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {"stripe-signature": f"t={ts},v1={sig}", "content-type": "application/json"}


async def counts() -> tuple[int, int]:
    async with SessionLocal() as s:
        return (await s.scalar(select(func.count()).select_from(Event)),
                await s.scalar(select(func.count()).select_from(Delivery)))


async def add_source(client, auth, endpoint_id, **kw) -> dict:
    body = {"name": "Stripe", "provider": "stripe", "secret": STRIPE_SECRET,
            "endpoint_id": endpoint_id, **kw}
    resp = await client.post("/v1/sources", json=body, headers=auth)
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_verifiers():
    body = b'{"a":1}'
    assert verify_stripe(STRIPE_SECRET, stripe_headers(body, ts=1000)["stripe-signature"], body,
                         now=1000)
    assert not verify_stripe(STRIPE_SECRET, stripe_headers(body, ts=1000)["stripe-signature"],
                             body, now=1301)  # replayed too late
    assert not verify_stripe(STRIPE_SECRET, stripe_headers(b'{"a":2}')["stripe-signature"], body)
    assert not verify_stripe(STRIPE_SECRET, "garbage", body)
    mac = hmac.new(b"s", body, hashlib.sha256).digest()
    assert verify_hmac("s", "sha256=" + mac.hex(), body)  # GitHub style
    assert verify_hmac("s", base64.b64encode(mac).decode(), body)  # Shopify style
    assert not verify_hmac("s", "sha256=" + mac.hex(), b'{"a":2}')
    assert not verify_hmac("s", "", body)


async def test_stripe_webhook_verified_deduped_and_delivered(client, auth):
    mine = await add_endpoint(client, auth, url="https://1.1.1.1/my-app", types=["none"])
    await add_endpoint(client, auth, url="https://8.8.8.8/customer")  # "*": must not get it
    src = await add_source(client, auth, mine["id"])
    path = "/in/" + src["url"].rsplit("/in/", 1)[1]
    body = json.dumps(STRIPE_EVENT).encode()

    assert (await client.post(path, content=body, headers={"stripe-signature": "t=1,v1=00"})
            ).status_code == 401
    for _ in range(3):  # Stripe retries: stored once
        resp = await client.post(path, content=body, headers=stripe_headers(body))
        assert resp.status_code == 200, resp.text
    assert await counts() == (1, 1)

    calls: list = []
    async with receiver(200, calls=calls) as rc:
        assert await run_once(rc) == 1
    [req] = calls
    assert req.url.path == "/my-app"
    sent = json.loads(req.content)
    assert sent["type"] == "payment_intent.succeeded" and sent["data"] == STRIPE_EVENT
    assert verify(mine["secret"], req.headers, req.content.decode())  # re-signed by us

    # Resending the event still goes only to the source's endpoint, never to "*" ones.
    [event] = (await client.get("/v1/events", headers=auth)).json()
    assert (await client.post(f"/v1/events/{event['id']}/resend", headers=auth)).json() == {
        "queued": 1}


async def test_hmac_source_and_ownership(client, auth):
    ep = await add_endpoint(client, auth, types=["none"])
    src = await add_source(client, auth, ep["id"], name="GitHub", provider="hmac",
                           secret="gh", signature_header="X-Hub-Signature-256")
    path = "/in/" + src["url"].rsplit("/in/", 1)[1]
    body = b'{"action":"opened"}'
    sig = "sha256=" + hmac.new(b"gh", body, hashlib.sha256).hexdigest()
    for _ in range(2):  # same body twice: a retry (or a replay), stored once
        assert (await client.post(path, content=body, headers={"X-Hub-Signature-256": sig})
                ).status_code == 200
    assert (await client.post(path, content=b"[1]", headers={
        "X-Hub-Signature-256": "sha256=" + hmac.new(b"gh", b"[1]", hashlib.sha256).hexdigest()})
            ).status_code == 415
    assert await counts() == (1, 1)

    other = (await client.post("/v1/apps", json={"name": "Other"},
                               headers={"Authorization": "Bearer test-admin-token"})).json()
    resp = await client.post("/v1/sources", headers={"Authorization": f"Bearer {other['api_key']}"},
                             json={"name": "x", "provider": "stripe", "secret": "s",
                                   "endpoint_id": ep["id"]})
    assert resp.status_code == 404  # can't point a source at another organization's endpoint
    assert (await client.delete(f"/v1/sources/{src['id']}", headers=auth)).status_code == 204
    assert (await client.post(path, content=body, headers={"X-Hub-Signature-256": sig})
            ).status_code == 404


def jwt_hs256(claims: dict, key: str, head: dict | None = None) -> str:
    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    signing = b64(json.dumps(head or {"alg": "HS256", "typ": "JWT"}).encode()) + "." + \
        b64(json.dumps(claims).encode())
    return signing + "." + b64(hmac.new(key.encode(), signing.encode(), hashlib.sha256).digest())


def test_verify_2c2p():
    claims = {"invoiceNo": "INV1", "respCode": "0000"}
    assert verify_2c2p("k", jwt_hs256(claims, "k")) == claims
    assert verify_2c2p("k", jwt_hs256(claims, "other")) is None
    assert verify_2c2p("k", jwt_hs256(claims, "", {"alg": "none"})) is None  # alg swap
    assert verify_2c2p("k", "not.a.jwt") is None and verify_2c2p("k", "x") is None


async def test_2c2p_forwarded_unchanged_with_template(client, auth):
    # The endpoint's template "{{data}}" sends the original body, so an existing 2C2P handler
    # (which decodes the JWT itself) works with no code change.
    ep = await add_endpoint(client, auth, types=["none"])
    await client.patch(f"/v1/endpoints/{ep['id']}", json={"transform": "{{data}}"}, headers=auth)
    src = await add_source(client, auth, ep["id"], name="2C2P", provider="2c2p", secret="sha")
    path = "/in/" + src["url"].rsplit("/in/", 1)[1]
    body = {"payload": jwt_hs256({"invoiceNo": "INV9", "respCode": "0000"}, "sha")}

    assert (await client.post(path, json={"payload": jwt_hs256({"invoiceNo": "INV9"}, "bad")})
            ).status_code == 401
    assert (await client.post(path, json={})).status_code == 401
    for _ in range(2):
        assert (await client.post(path, json=body)).status_code == 200
    assert await counts() == (1, 1)
    [event] = (await client.get("/v1/events", headers=auth)).json()
    assert event["event_type"] == "2c2p.0000"

    calls: list = []
    async with receiver(200, calls=calls) as rc:
        assert await run_once(rc) == 1
    assert json.loads(calls[0].content) == body
