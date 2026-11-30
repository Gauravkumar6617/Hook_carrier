import asyncio
import hashlib
import hmac
import ipaddress
import secrets
import socket
from urllib.parse import urlsplit

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import get_session
from app.models import App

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


async def get_current_app(
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(get_session),
) -> App:
    """Resolve the tenant from its API key. Every tenant-scoped route depends on this."""
    key_hash = hash_api_key(_bearer_token(authorization))
    app = await session.scalar(select(App).where(App.api_key_hash == key_hash))
    if app is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
    return app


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
    allow_insecure = get_settings().allow_insecure_endpoints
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
