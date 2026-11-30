import hashlib
import hmac
import secrets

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
