"""Tests for the security hardening: headers, API key scopes, rate limits, audit log,
encryption at rest, two-factor login, email flows, data export/deletion, DNS pinning."""

import asyncio
import base64
import hashlib
import json
import re

import httpx
from sqlalchemy import select, text

import app.security as security
from app import mail
from app.config import get_settings
from app.crypto import PREFIX, totp
from app.db import SessionLocal
from app.guards import redis_client
from app.main import DASHBOARD
from app.models import Endpoint, User
from app.worker import housekeeping, run_once
from tests.test_auth import PW, browser, signup
from tests.test_delivery import add_endpoint, deliveries, receiver


async def sql(query: str):
    async with SessionLocal() as s:
        result = await s.execute(text(query))
        await s.commit()
        return result


# --- headers ------------------------------------------------------------------------------


async def test_dashboard_sends_a_strict_content_security_policy(client):
    resp = await client.get("/dashboard")
    csp = resp.headers["content-security-policy"]
    js = re.search(r"<script>(.*?)</script>", DASHBOARD.read_text(), re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    assert f"'sha256-{digest}'" in csp  # exactly our inline script may run
    assert "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp.split("style-src")[0]
    assert "googleapis" not in resp.text and "gstatic" not in resp.text  # fonts are local
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["strict-transport-security"].startswith("max-age=")  # test client is https
    assert (await client.get("/static/fonts/Kalam-400.woff2")).status_code == 200


async def test_admin_api_is_off_without_a_real_token(client, monkeypatch):
    for token in ("", "change-me"):
        monkeypatch.setattr(get_settings(), "admin_token", token)
        resp = await client.post("/v1/apps", json={"name": "x"},
                                 headers={"Authorization": f"Bearer {token or 'x'}"})
        assert resp.status_code == 403 and "off" in resp.json()["detail"]


# --- API keys -------------------------------------------------------------------------------


async def test_api_keys_have_scopes_expiry_revocation_and_last_used(client):
    await signup(client, "owner@example.com")
    send = (await client.post("/v1/org/api-keys", json={"name": "Checkout", "scope": "send"})).json()
    assert send["api_key"].startswith("hc_live_") and send["prefix"] == send["api_key"][:12]
    async with browser() as server:
        h = {"Authorization": f"Bearer {send['api_key']}"}
        ok = await server.post("/v1/events", json={"event_type": "a.b", "payload": {}}, headers=h)
        assert ok.status_code == 202
        assert (await server.get("/v1/deliveries", headers=h)).status_code == 403  # send-only

        full = (await client.post("/v1/org/api-keys", json={"name": "Ops", "expires_in_days": 1})).json()
        hf = {"Authorization": f"Bearer {full['api_key']}"}
        assert (await server.get("/v1/deliveries", headers=hf)).status_code == 200
        await sql("UPDATE api_keys SET expires_at = now() - interval '1s' WHERE name = 'Ops'")
        assert (await server.get("/v1/deliveries", headers=hf)).status_code == 401  # expired

        assert (await client.delete(f"/v1/org/api-keys/{send['id']}")).status_code == 204
        again = await server.post("/v1/events", json={"event_type": "a.b", "payload": {}}, headers=h)
        assert again.status_code == 401  # revoked

    keys = (await client.get("/v1/org/api-keys")).json()
    assert [k["name"] for k in keys] == ["Ops"] and "api_key" not in keys[0] and "key_hash" not in keys[0]
    async with SessionLocal() as s:
        last_used = (await s.execute(text("SELECT last_used_at FROM api_keys WHERE name = 'Checkout'"))).scalar()
    assert last_used is not None


async def test_members_cannot_manage_keys_or_read_the_audit_log(client):
    await signup(client, "owner@example.com")
    invite = (await client.post("/v1/org/invites", json={})).json()
    async with browser() as bob:
        await signup(bob, "bob@example.com", invite=invite["token"], name="Bob")
        assert (await bob.post("/v1/org/api-keys", json={"name": "x"})).status_code == 403
        assert (await bob.get("/v1/org/audit")).status_code == 403
        assert (await bob.get("/v1/org/export")).status_code == 403


# --- rate limits ------------------------------------------------------------------------------


async def test_each_organization_has_an_event_rate_limit(client, auth, monkeypatch):
    monkeypatch.setattr(get_settings(), "ingest_limit_per_second", 2)
    event = {"event_type": "a.b", "payload": {}}
    codes = [r.status_code for r in await asyncio.gather(
        *[client.post("/v1/events", json=event, headers=auth) for _ in range(5)])]
    # 5 at once against 2/second: even across a second boundary at most 4 get in
    assert codes.count(429) >= 1 and set(codes) <= {202, 429}


async def test_login_lockout_is_shared_and_survives_restarts(client):
    await signup(client, "victim@example.com")
    async with browser() as c:
        for _ in range(5):
            await c.post("/v1/auth/login", json={"email": "victim@example.com", "password": "wrong-password-1"})
    # The counter is in Redis or Postgres, not in this process.
    if r := redis_client():
        count = int(await r.get("rl:login:email:victim@example.com"))
    else:
        async with SessionLocal() as s:
            count = await s.scalar(text("SELECT count FROM rate_buckets WHERE key = 'login:email:victim@example.com'"))
    assert count == 5


# --- audit log --------------------------------------------------------------------------------


async def test_audit_log_records_who_did_what(client):
    await signup(client, "owner@example.com", org="Audited")
    ep = await add_endpoint(client, {})
    await client.post(f"/v1/endpoints/{ep['id']}/rotate-secret", json={"overlap_hours": 1})
    await client.post("/v1/org/api-keys", json={"name": "CI"})
    entries = (await client.get("/v1/org/audit")).json()
    actions = [e["action"] for e in entries]
    assert {"organization.created", "endpoint.created", "endpoint.secret_rotated",
            "api_key.created"} <= set(actions)
    assert all(e["actor"] == "owner@example.com" for e in entries)
    assert entries[0]["created_at"] >= entries[-1]["created_at"]  # newest first


# --- encryption at rest -------------------------------------------------------------------------


async def test_signing_secrets_are_encrypted_in_the_database(client, auth):
    ep = await add_endpoint(client, auth)
    async with SessionLocal() as s:
        stored = await s.scalar(select(Endpoint.secret))
    assert stored.startswith(PREFIX) and ep["secret"] not in stored
    # ...and deliveries still verify with the secret the customer was given
    await client.post("/v1/events", json={"event_type": "a.b", "payload": {}}, headers=auth)
    calls: list = []
    async with receiver(200, calls=calls) as rc:
        await run_once(rc)
    from app.signing import verify
    assert verify(ep["secret"], calls[0].headers, calls[0].content.decode())


# --- two-factor login ----------------------------------------------------------------------------


async def test_two_factor_login_and_no_code_reuse(client):
    await signup(client, "ada@example.com")
    setup = (await client.post("/v1/auth/2fa/setup")).json()
    assert setup["otpauth_uri"].startswith("otpauth://totp/")
    assert (await client.post("/v1/auth/2fa/enable", json={"code": "000000"})).status_code == 400
    me = (await client.post("/v1/auth/2fa/enable", json={"code": totp(setup["secret"])})).json()
    assert me["two_factor_enabled"] is True
    async with SessionLocal() as s:
        assert (await s.scalar(select(User.totp_secret))).startswith(PREFIX)

    async with browser() as c:
        creds = {"email": "ada@example.com", "password": PW}
        need = await c.post("/v1/auth/login", json=creds)
        assert need.status_code == 401 and need.json()["detail"] == "two_factor_required"
        # The code used to turn it on can't be replayed; wait for the next one.
        await sql("UPDATE users SET totp_last_step = totp_last_step - 1")
        code = totp(setup["secret"])
        assert (await c.post("/v1/auth/login", json={**creds, "code": code})).status_code == 200
        replay = await c.post("/v1/auth/login", json={**creds, "code": code})
        assert replay.status_code == 401  # same code twice: refused


# --- email: verification and password reset ------------------------------------------------------


async def test_email_verification_and_password_reset(client, monkeypatch):
    sent: list[tuple[str, str]] = []

    async def capture(to, subject, body):
        sent.append((to, body))
    monkeypatch.setattr(mail, "send", capture)

    me = (await signup(client, "ada@example.com")).json()
    assert me["email_verified"] is False
    token = re.search(r"verify-email#token=(\S+)", sent[-1][1]).group(1)
    assert (await client.post("/v1/auth/verify-email", json={"token": token})).status_code == 204
    assert (await client.get("/v1/auth/me")).json()["email_verified"] is True
    assert (await client.post("/v1/auth/verify-email", json={"token": token})).status_code == 400  # once

    async with browser() as other:
        unknown = await other.post("/v1/auth/forgot-password", json={"email": "nobody@example.com"})
        known = await other.post("/v1/auth/forgot-password", json={"email": "ada@example.com"})
        assert unknown.json() == known.json()  # same answer: no account discovery
        reset = re.search(r"reset-password#token=(\S+)", sent[-1][1]).group(1)
        new = {"token": reset, "password": "a whole new password"}
        assert (await other.post("/v1/auth/reset-password", json=new)).status_code == 204
        assert (await other.post("/v1/auth/reset-password", json=new)).status_code == 400
    assert (await client.get("/v1/auth/me")).status_code == 401  # signed out everywhere
    async with browser() as c:
        ok = await c.post("/v1/auth/login", json={"email": "ada@example.com", "password": "a whole new password"})
        assert ok.status_code == 200


async def test_verification_can_be_required_for_keys_and_invites(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "require_email_verification", True)
    await signup(client, "ada@example.com")
    assert (await client.post("/v1/org/api-keys", json={"name": "x"})).status_code == 403
    assert (await client.post("/v1/org/invites", json={})).status_code == 403


# --- sessions ---------------------------------------------------------------------------------------


async def test_log_out_other_devices(client):
    await signup(client, "ada@example.com")
    async with browser() as laptop:
        await laptop.post("/v1/auth/login", json={"email": "ada@example.com", "password": PW})
        assert (await client.post("/v1/auth/sessions/revoke-others")).json() == {"revoked": 1}
        assert (await laptop.get("/v1/auth/me")).status_code == 401
    assert (await client.get("/v1/auth/me")).status_code == 200


# --- data: retention, export, deletion ---------------------------------------------------------------


async def test_export_has_the_data_and_no_secrets(client):
    await signup(client, "ada@example.com", org="Export me")
    key = (await client.post("/v1/org/api-keys", json={"name": "Server"})).json()["api_key"]
    await add_endpoint(client, {})
    await client.post("/v1/events", json={"event_type": "order.paid", "payload": {"n": 1}})
    resp = await client.get("/v1/org/export")
    assert "attachment" in resp.headers["content-disposition"]
    rows = [json.loads(line) for line in resp.text.splitlines()]
    kinds = {r["type"] for r in rows}
    assert {"organization", "member", "endpoint", "event", "delivery", "api_key"} <= kinds
    assert "whsec_" not in resp.text and "enc:v1:" not in resp.text and "scrypt$" not in resp.text
    assert key not in resp.text and "key_hash" not in resp.text


async def test_housekeeping_deletes_old_data_and_expired_sessions(client, auth):
    await add_endpoint(client, auth)
    await client.post("/v1/events", json={"event_type": "old", "payload": {}}, headers=auth)
    async with receiver(200) as rc:
        await run_once(rc)
    await client.post("/v1/events", json={"event_type": "new", "payload": {}}, headers=auth)
    await sql("UPDATE events SET created_at = now() - interval '90 days' WHERE event_type = 'old'")
    await signup(client, "ada@example.com")
    await sql("UPDATE sessions SET expires_at = now() - interval '1s'")
    await housekeeping()
    async with SessionLocal() as s:
        types = list(await s.scalars(text("SELECT event_type FROM events")))
        sessions = await s.scalar(text("SELECT count(*) FROM sessions"))
    assert types == ["new"] and sessions == 0
    assert len(await deliveries()) == 1  # the old event's delivery went with it


async def test_delete_organization_and_account(client):
    await signup(client, "ada@example.com", org="Doomed")
    assert (await client.request("DELETE", "/v1/org", json={"confirm": "wrong"})).status_code == 400
    assert (await client.request("DELETE", "/v1/org", json={"confirm": "Doomed"})).status_code == 204

    async with browser() as c:
        await signup(c, "solo@example.com", org="Solo")
        invite = (await c.post("/v1/org/invites", json={})).json()
        async with browser() as bob:
            await signup(bob, "bob@example.com", invite=invite["token"], name="Bob")
        # Solo has another member and no other owner: can't just walk away
        blocked = await c.request("DELETE", "/v1/auth/me", json={"password": PW})
        assert blocked.status_code == 409
        members = (await c.get("/v1/org/members")).json()["members"]
        bob_id = next(m["id"] for m in members if m["email"] == "bob@example.com")
        assert (await c.patch(f"/v1/org/members/{bob_id}", json={"role": "owner"})).status_code == 204
        assert (await c.request("DELETE", "/v1/auth/me", json={"password": PW})).status_code == 204
    async with SessionLocal() as s:
        emails = set(await s.scalars(select(User.email)))
        orgs = set(await s.scalars(text("SELECT name FROM apps")))
    # Doomed is gone but Ada's account isn't; Solo stays because Bob owns it now.
    assert emails == {"ada@example.com", "bob@example.com"} and orgs == {"Solo"}


# --- DNS rebinding: we connect to the IP that passed the check ---------------------------------


async def test_worker_pins_the_checked_ip(client, auth, monkeypatch):
    answers = {"hooks.example.com": ["93.184.215.14"]}

    async def fake_resolve(host, port):
        return answers[host]
    monkeypatch.setattr(security, "resolve", fake_resolve)

    await add_endpoint(client, auth, url="https://hooks.example.com:8443/in")
    await client.post("/v1/events", json={"event_type": "a.b", "payload": {}}, headers=auth)
    calls: list[httpx.Request] = []
    async with receiver(200, calls=calls) as rc:
        await run_once(rc)
    req = calls[0]
    assert req.url.host == "93.184.215.14" and req.url.port == 8443
    assert req.headers["host"] == "hooks.example.com:8443"
    assert req.extensions["sni_hostname"] == "hooks.example.com"

    answers["hooks.example.com"] = ["10.0.0.7"]  # DNS now points inside the network
    await client.post("/v1/events", json={"event_type": "a.b", "payload": {}}, headers=auth)
    async with receiver(200, calls=calls) as rc:
        await run_once(rc)
    assert len(calls) == 1  # nothing sent
    latest = sorted(await deliveries(), key=lambda d: d.created_at)[-1]
    assert "non-public address" in latest.last_error
