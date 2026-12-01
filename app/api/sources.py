"""Inbound webhooks: providers (Stripe, GitHub, Shopify...) send to /in/{source}; Hook_carrier
checks the signature, stores the webhook once, answers 200 straight away, and delivers it to
your endpoint with retries, the dead-letter queue and replay. Your app can be down or
mid-deploy and nothing is lost."""

import hashlib
import json
import re
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.crypto import decrypt, encrypt
from app.db import get_session
from app.guards import hit, record
from app.models import App, Endpoint, Source
from app.schemas import SourceCreate, SourceOut
from app.security import get_current_app
from app.services.events import IdempotencyConflict, ingest_event
from app.signing import verify_2c2p, verify_hmac, verify_stripe

router = APIRouter(tags=["inbound"])


def _out(request: Request, source: Source) -> SourceOut:
    base = get_settings().public_url or str(request.base_url)
    return SourceOut(**SourceOut.model_validate(source).model_dump(exclude={"url"}),
                     url=f"{base.rstrip('/')}/in/{source.id}")


@router.post("/v1/sources", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
async def create_source(
    body: SourceCreate,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> SourceOut:
    """Get a URL to give a provider. Webhooks sent to it are delivered to `endpoint_id`."""
    owned = await session.scalar(select(Endpoint.id).where(
        Endpoint.id == body.endpoint_id, Endpoint.app_id == app.id))
    if owned is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    source = Source(app_id=app.id, endpoint_id=body.endpoint_id, name=body.name,
                    provider=body.provider, secret=encrypt(body.secret),
                    signature_header=body.signature_header if body.provider == "hmac" else None)
    session.add(source)
    await session.flush()
    record(session, request, app.id, "source.created", body.name, provider=body.provider)
    await session.commit()
    await session.refresh(source)
    return _out(request, source)


@router.get("/v1/sources", response_model=list[SourceOut])
async def list_sources(
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> list[SourceOut]:
    rows = await session.scalars(
        select(Source).where(Source.app_id == app.id).order_by(Source.created_at))
    return [_out(request, s) for s in rows]


@router.delete("/v1/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_source(
    source_id: uuid.UUID,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> None:
    """The URL stops working at once. Its received webhooks are deleted with it."""
    gone = await session.scalar(delete(Source).where(
        Source.id == source_id, Source.app_id == app.id).returning(Source.name))
    if gone is None:
        raise HTTPException(status_code=404, detail="Source not found")
    record(session, request, app.id, "source.deleted", gone)
    await session.commit()


@router.post("/in/{source_id}")
async def receive(
    source_id: uuid.UUID, request: Request, session: AsyncSession = Depends(get_session)
) -> dict[str, bool]:
    """Public: where providers send webhooks. 401 on a bad signature (providers retry those),
    200 once the webhook is stored, including for a repeat of one already received."""
    source = await session.get(Source, source_id)
    if source is None:
        raise HTTPException(status_code=404, detail="Unknown source")
    body = await request.body()
    try:
        payload = json.loads(body)
    except ValueError:
        payload = None
    secret, claims = decrypt(source.secret), None
    if source.provider == "stripe":
        ok = verify_stripe(secret, request.headers.get("stripe-signature", ""), body)
    elif source.provider == "2c2p":  # the signature is inside the body
        token = payload.get("payload") if isinstance(payload, dict) else None
        claims = verify_2c2p(secret, token) if isinstance(token, str) else None
        ok = claims is not None
    else:
        ok = verify_hmac(secret, request.headers.get(source.signature_header, ""), body)
    if not ok:
        raise HTTPException(status_code=401, detail="Signature doesn't match")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=415, detail="Expected a JSON object")
    if not await hit(f"ingest:{source.app_id}", 1, get_settings().ingest_limit_per_second):
        raise HTTPException(status_code=429, detail="Too many events this second",
                            headers={"Retry-After": "1"})

    # Dedupe on Stripe's event id; for other providers on the body itself, so a provider's
    # retry, or an attacker replaying a captured webhook, is stored only once.
    # 2C2P: one event per invoice and result (stored as received, so the JWT stays verifiable).
    provider_id, kind = None, payload.get("type")
    if source.provider == "stripe":
        provider_id = payload.get("id")
    elif claims and claims.get("invoiceNo"):
        provider_id = f"{claims['invoiceNo']}:{claims.get('respCode')}"
        kind = f"2c2p.{claims.get('respCode')}"
    key = f"in:{source.id}:{provider_id or hashlib.sha256(body).hexdigest()}"
    kind = kind if isinstance(kind, str) else ""
    event_type = re.sub(r"[^a-zA-Z0-9_.\-]", "_", kind)[:200] or "webhook"
    try:
        await ingest_event(session, source.app_id, event_type, payload, key, source_id=source.id)
    except IdempotencyConflict:
        pass  # same provider event id, different body: keep the first, still acknowledge
    return {"received": True}
