import asyncio
import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from fastapi import Cookie, Depends, Header, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import get_session
from app.models import App, LoginSession, Membership, User

SESSION_COOKIE = "hc_session"

API_KEY_PREFIX = "hf_live_"


def generate_api_key() -> str:
    return API_KEY_PREFIX + secrets.token_urlsafe(32)


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode()).hexdigest()


def _bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return authorization.removeprefix("Bearer ").strip()


def hash_token(token: str) -> str:
    """Session and invite tokens are random, so a plain SHA-256 is enough to store them."""
    return hashlib.sha256(token.encode()).hexdigest()


# --- passwords: scrypt from the standard library -----------------------------------

_SCRYPT = {"n": 2**14, "r": 8, "p": 1}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, dklen=32, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, digest = stored.split("$")
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt),
                                dklen=len(expected), **_SCRYPT)
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)


# A real hash to check against when the email doesn't exist, so a login for an unknown
# email takes as long as one for a known email (no account enumeration by timing).
DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(16))


# --- who is calling: an API key (servers) or a login session (people) --------------


@dataclass
class Login:
    user: User
    app: App
    role: str
    session: LoginSession


async def _login_from_cookie(token: str | None, session: AsyncSession) -> Login | None:
    if not token:
        return None
    row = (
        await session.execute(
            select(LoginSession, User, App, Membership.role)
            .join(User, User.id == LoginSession.user_id)
            .join(App, App.id == LoginSession.app_id)
            # Membership is re-checked on every request: removing someone logs them out.
            .join(Membership, (Membership.user_id == User.id) & (Membership.app_id == App.id))
            .where(LoginSession.token_hash == hash_token(token),
                   LoginSession.expires_at > func.now())
        )
    ).first()
    return Login(user=row[1], app=row[2], role=row[3], session=row[0]) if row else None


async def get_login(
    hc_session: str | None = Cookie(default=None),
    session: AsyncSession = Depends(get_session),
) -> Login:
    """For dashboard-only routes: requires a logged-in person."""
    login = await _login_from_cookie(hc_session, session)
    if login is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Log in first")
    return login


def require_owner(login: Login = Depends(get_login)) -> Login:
    if login.role != "owner":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only organization owners can do this")
    return login


async def get_current_app(
    authorization: str | None = Header(default=None),
    hc_session: str | None = Cookie(default=None),
    session: AsyncSession = Depends(get_session),
) -> App:
    """Resolve the tenant. Every tenant-scoped route depends on this.

    Servers send `Authorization: Bearer <api key>`; people in the dashboard send the
    session cookie, which acts for the organization they currently have selected.
    """
    if authorization or not hc_session:
        key_hash = hash_api_key(_bearer_token(authorization))
        app = await session.scalar(select(App).where(App.api_key_hash == key_hash))
        if app is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
        return app
    login = await _login_from_cookie(hc_session, session)
    if login is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Your session has expired. Log in again.")
    return login.app


def require_admin(authorization: str | None = Header(default=None)) -> None:
    """Protects tenant creation. Constant-time comparison avoids timing attacks."""
    token = _bearer_token(authorization)
    if not hmac.compare_digest(token, get_settings().admin_token):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin token required")


class UnsafeDestination(ValueError):
    """Endpoint URL is not https, or points into a private network (SSRF)."""


async def check_destination(url: str) -> None:
    """Allow only https:// URLs that resolve to public IPs.

    Runs when an endpoint is created and again before every send, because DNS can
    change after creation. ALLOW_INSECURE_ENDPOINTS=true (local demo only) permits
    http:// and private addresses, e.g. the mock receiver on the Docker network.
    """
    settings = get_settings()
    demo = settings.demo_receiver_url
    if demo and re.fullmatch(re.escape(demo) + r"/[A-Za-z0-9_-]{8,64}", url):
        return  # the bundled test server, at exactly its own address
    allow_insecure = settings.allow_insecure_endpoints
    parts = urlsplit(url)
    if parts.scheme != "https" and not (allow_insecure and parts.scheme == "http"):
        raise UnsafeDestination("Endpoint URL must use https://")
    if not parts.hostname:
        raise UnsafeDestination("Endpoint URL has no host")
    if allow_insecure:
        return
    # ponytail: check-then-connect leaves a DNS-rebinding window; pin the resolved IP
    # in a custom httpx transport if that threat matters.
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(parts.hostname, parts.port or 443)
    except socket.gaierror:
        raise UnsafeDestination(f"Cannot resolve {parts.hostname}") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise UnsafeDestination(f"{parts.hostname} resolves to non-public address {ip}")
