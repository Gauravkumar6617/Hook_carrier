import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.crypto import encrypt
from app.db import get_session
from app.guards import record
from app.models import App, Endpoint
from app.rules import envelope, matches, render
from app.schemas import (
    EndpointCreate,
    EndpointCreated,
    EndpointHealth,
    EndpointOut,
    EndpointUpdate,
    PreviewIn,
    PreviewOut,
    RotateIn,
)
from app.security import UnsafeDestination, check_destination, get_current_app
from app.signing import generate_secret

router = APIRouter(prefix="/v1/endpoints", tags=["endpoints"])


@router.post("", response_model=EndpointCreated, status_code=status.HTTP_201_CREATED)
async def create_endpoint(
    body: EndpointCreate,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> EndpointCreated:
    """Register a URL to receive webhooks. https only; private networks are refused (SSRF)."""
    try:
        await check_destination(body.url)
    except UnsafeDestination as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    secret = generate_secret()
    endpoint = Endpoint(app_id=app.id, url=body.url, secret=encrypt(secret),
                        **body.model_dump(exclude={"url"}, mode="json"))
    session.add(endpoint)
    await session.flush()
    record(session, request, app.id, "endpoint.created", body.url)
    await session.commit()
    await session.refresh(endpoint)
    return EndpointCreated(**EndpointOut.model_validate(endpoint).model_dump(), secret=secret)


@router.get("", response_model=list[EndpointOut])
async def list_endpoints(
    app: App = Depends(get_current_app), session: AsyncSession = Depends(get_session)
):
    return await session.scalars(
        select(Endpoint).where(Endpoint.app_id == app.id).order_by(Endpoint.created_at)
    )


HEALTH = text("""
    SELECT e.id, e.url, e.event_types, e.status, e.rate_limit_per_second,
           e.consecutive_failures, e.circuit_open_until,
           e.filter IS NOT NULL AS has_filter, e.transform IS NOT NULL AS has_transform,
           count(a.id) AS attempts,
           count(a.id) FILTER (WHERE a.error IS NULL) AS successes,
           percentile_cont(0.5)  WITHIN GROUP (ORDER BY a.duration_ms) AS p50_ms,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY a.duration_ms) AS p95_ms,
           max(a.created_at) AS last_attempt_at
      FROM endpoints e
 LEFT JOIN deliveries d ON d.endpoint_id = e.id
 LEFT JOIN attempts a ON a.delivery_id = d.id AND a.created_at > now() - interval '1 hour'
     WHERE e.app_id = :app_id
  GROUP BY e.id ORDER BY e.created_at
""")


@router.get("/health", response_model=list[EndpointHealth])
async def endpoint_health(
    app: App = Depends(get_current_app), session: AsyncSession = Depends(get_session)
) -> list[dict]:
    """Per endpoint, last hour: attempts, successes, p50/p95 response time."""
    return [dict(r._mapping) for r in await session.execute(HEALTH, {"app_id": app.id})]


async def _owned(session: AsyncSession, app: App, endpoint_id: uuid.UUID) -> Endpoint:
    endpoint = await session.scalar(
        select(Endpoint).where(Endpoint.id == endpoint_id, Endpoint.app_id == app.id)
    )
    if endpoint is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    return endpoint


@router.get("/{endpoint_id}", response_model=EndpointOut)
async def get_endpoint(
    endpoint_id: uuid.UUID,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> Endpoint:
    return await _owned(session, app, endpoint_id)


@router.patch("/{endpoint_id}", response_model=EndpointOut)
async def update_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointUpdate,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> Endpoint:
    """Change filters, template, rate limit or status. Send null to clear a setting."""
    endpoint = await _owned(session, app, endpoint_id)
    changes = body.model_dump(exclude_unset=True, exclude={"reset_circuit"}, mode="json")
    if "event_types" in changes and changes["event_types"] is None:
        del changes["event_types"]
    for field, value in changes.items():
        setattr(endpoint, field, value)
    if body.reset_circuit:
        endpoint.circuit_open_until, endpoint.consecutive_failures = None, 0
    record(session, request, app.id, "endpoint.updated", endpoint.url,
           changed=sorted(changes) + (["circuit reset"] if body.reset_circuit else []))
    await session.commit()
    await session.refresh(endpoint)
    return endpoint


@router.post("/{endpoint_id}/rotate-secret", response_model=EndpointCreated)
async def rotate_secret(
    endpoint_id: uuid.UUID,
    body: RotateIn,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> EndpointCreated:
    """New signing secret. Until the overlap ends, every webhook is signed with both the new
    and the old secret, so the receiver can switch over whenever it's ready."""
    endpoint = await _owned(session, app, endpoint_id)
    secret = generate_secret()
    endpoint.old_secret, endpoint.secret = endpoint.secret, encrypt(secret)
    endpoint.old_secret_expires_at = datetime.now(UTC) + timedelta(hours=body.overlap_hours)
    record(session, request, app.id, "endpoint.secret_rotated", endpoint.url,
           overlap_hours=body.overlap_hours)
    await session.commit()
    await session.refresh(endpoint)
    return EndpointCreated(**EndpointOut.model_validate(endpoint).model_dump(), secret=secret)


@router.post("/{endpoint_id}/preview", response_model=PreviewOut)
async def preview(
    endpoint_id: uuid.UUID,
    body: PreviewIn,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> PreviewOut:
    """Try this endpoint's filter and template on a sample event, without sending anything."""
    endpoint = await _owned(session, app, endpoint_id)
    env = envelope(body.event_type, datetime.now(UTC).isoformat(), body.payload)
    subscribed = bool({body.event_type, "*"} & set(endpoint.event_types))
    return PreviewOut(
        matches=subscribed and matches(endpoint.filter, env),
        body=env if endpoint.transform is None else render(endpoint.transform, env),
    )


@router.delete("/{endpoint_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_endpoint(
    endpoint_id: uuid.UUID,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> None:
    """Delete an endpoint and its delivery history."""
    url = await session.scalar(
        delete(Endpoint).where(Endpoint.id == endpoint_id, Endpoint.app_id == app.id)
        .returning(Endpoint.url)
    )
    if url is None:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    record(session, request, app.id, "endpoint.deleted", url)
    await session.commit()
