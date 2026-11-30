from contextlib import asynccontextmanager

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.db import SessionLocal
from app.main import app as fastapi_app
from app.models import User

PW = "correct horse battery"


@asynccontextmanager
async def browser():
    """A separate client = a separate person with their own cookie jar."""
    async with AsyncClient(transport=ASGITransport(app=fastapi_app), base_url="https://test") as c:
        yield c


async def signup(c, email, org="Acme", invite=None, name="Ada"):
    body = {"name": name, "email": email, "password": PW}
    body |= {"invite": invite} if invite else {"org_name": org}
    return await c.post("/v1/auth/signup", json=body)


async def test_signup_creates_org_owner_and_session(client):
    resp = await signup(client, "Ada@Example.com")
    assert resp.status_code == 201, resp.text
    me = resp.json()
    assert me["email"] == "ada@example.com"
    assert me["org"]["name"] == "Acme" and me["org"]["role"] == "owner"
    cookie = resp.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie
    assert (await client.get("/v1/auth/me")).json()["id"] == me["id"]
    # the cookie also works on tenant routes, as that organization
    assert (await client.get("/v1/stats")).status_code == 200
    async with SessionLocal() as s:
        user = await s.scalar(select(User))
    assert user.password_hash.startswith("scrypt$") and PW not in user.password_hash


async def test_signup_validation_and_duplicates(client):
    bad = await client.post("/v1/auth/signup", json={"name": "A", "email": "a@b.co", "password": "short", "org_name": "X"})
    assert bad.status_code == 422
    assert (await signup(client, "a@b.co")).status_code == 201
    async with browser() as other:
        assert (await signup(other, "A@B.co")).status_code == 409


async def test_login_logout_and_wrong_password(client):
    await signup(client, "ada@example.com")
    async with browser() as c:
        wrong = await c.post("/v1/auth/login", json={"email": "ada@example.com", "password": "nope-nope-nope"})
        assert wrong.status_code == 401
        unknown = await c.post("/v1/auth/login", json={"email": "who@example.com", "password": PW})
        assert unknown.status_code == 401 and unknown.json() == wrong.json()  # no enumeration
        ok = await c.post("/v1/auth/login", json={"email": "ADA@example.com", "password": PW})
        assert ok.status_code == 200
        assert (await c.post("/v1/auth/logout")).status_code == 204
        assert (await c.get("/v1/auth/me")).status_code == 401


async def test_repeated_wrong_passwords_are_throttled(client):
    await signup(client, "victim@example.com")
    async with browser() as c:
        for _ in range(5):
            await c.post("/v1/auth/login", json={"email": "victim@example.com", "password": "guess-guess-1"})
        locked = await c.post("/v1/auth/login", json={"email": "victim@example.com", "password": PW})
        assert locked.status_code == 429  # even the right password waits out the lockout


async def test_invite_flow_member_permissions_and_removal(client):
    owner = (await signup(client, "owner@example.com", org="Team org")).json()
    await client.post("/v1/events", json={"event_type": "a.b", "payload": {}})
    invite = (await client.post("/v1/org/invites", json={"email": "bob@example.com"})).json()

    async with browser() as bob:
        joined = await signup(bob, "bob@example.com", invite=invite["token"], name="Bob")
        assert joined.status_code == 201
        me = joined.json()
        assert me["org"]["id"] == owner["org"]["id"] and me["org"]["role"] == "member"
        assert (await bob.get("/v1/stats")).json()["events"] == 1  # same organization's data
        # members can't do owner things
        assert (await bob.post("/v1/org/api-key")).status_code == 403
        assert (await bob.post("/v1/org/invites", json={})).status_code == 403

        # an invite works once
        async with browser() as eve:
            reuse = await signup(eve, "eve@example.com", invite=invite["token"])
            assert reuse.status_code == 400

        members = (await client.get("/v1/org/members")).json()["members"]
        assert {m["email"] for m in members} == {"owner@example.com", "bob@example.com"}
        removed = await client.delete(f"/v1/org/members/{me['id']}")
        assert removed.status_code == 204
        assert (await bob.get("/v1/stats")).status_code == 401  # kicked out immediately
    assert (await client.delete(f"/v1/org/members/{owner['id']}")).status_code == 400


async def test_switch_between_organizations(client):
    first = (await signup(client, "ada@example.com", org="First")).json()
    async with browser() as other:
        await signup(other, "zed@example.com", org="Second")
        invite = (await other.post("/v1/org/invites", json={"role": "owner"})).json()
    me = (await client.post("/v1/auth/accept-invite", json={"token": invite["token"]})).json()
    assert me["org"]["name"] == "Second" and len(me["orgs"]) == 2
    await client.post("/v1/events", json={"event_type": "in.second", "payload": {}})
    back = (await client.post("/v1/auth/switch", json={"org_id": first["org"]["id"]})).json()
    assert back["org"]["name"] == "First"
    assert (await client.get("/v1/stats")).json()["events"] == 0  # data stays per organization


async def test_rotated_api_key_works_and_old_one_stops(client):
    await signup(client, "ada@example.com")
    key1 = (await client.post("/v1/org/api-key")).json()["api_key"]
    key2 = (await client.post("/v1/org/api-key")).json()["api_key"]
    async with browser() as server:
        ok = await server.get("/v1/stats", headers={"Authorization": f"Bearer {key2}"})
        old = await server.get("/v1/stats", headers={"Authorization": f"Bearer {key1}"})
    assert ok.status_code == 200 and old.status_code == 401


async def test_no_cookie_no_key_is_rejected(client):
    assert (await client.get("/v1/stats")).status_code == 401
    assert (await client.get("/v1/auth/me")).status_code == 401
