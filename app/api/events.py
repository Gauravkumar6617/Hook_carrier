import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import get_session
from app.guards import hit, record
from app.models import App, Delivery, Event
from app.schemas import EventCreate, EventOut, EventSummary
from app.security import get_current_app
from app.services.events import IdempotencyConflict, ingest_event, resend_event

router = APIRouter(prefix="/v1/events", tags=["events"])


@router.post("", response_model=EventOut, status_code=status.HTTP_202_ACCEPTED)
async def create_event(
    body: EventCreate,
    response: Response,
    idempotency_key: str | None = Header(default=None, max_length=255),
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> Event:
    """Accept an event for delivery.

    Send an `Idempotency-Key` header to make retries safe: the same key always
    returns the original event and never creates a second one.
    Each organization may send INGEST_LIMIT_PER_SECOND events per second (429 above).
    """
    if not await hit(f"ingest:{app.id}", 1, get_settings().ingest_limit_per_second):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many events this second. Slow down and retry.",
                            headers={"Retry-After": "1"})
    try:
        result = await ingest_event(session, app.id, body.event_type, body.payload, idempotency_key)
    except IdempotencyConflict:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Idempotency-Key was already used with a different event body",
        ) from None

    if result.replayed:
        response.headers["Idempotent-Replayed"] = "true"
    return result.event


@router.get("/{event_id}", response_model=EventOut)
async def get_event(
    event_id: uuid.UUID,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> Event:
    # Always scope by app_id: one tenant must never see another tenant's events.
    event = await session.scalar(
        select(Event).where(Event.id == event_id, Event.app_id == app.id)
    )
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return event


@router.get("", response_model=list[EventSummary])
async def list_events(
    q: str | None = Query(None, max_length=200, description="Search type, ID, key or payload"),
    before: datetime | None = Query(None, description="Cursor: created_at of the last row seen"),
    limit: int = Query(50, ge=1, le=200),
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    """Newest first, with a count of this event's deliveries per status."""
    counts = [
        func.count(Delivery.id).filter(Delivery.status == s).label(s)
        for s in ("pending", "delivered", "failed")
    ]
    stmt = (
        select(Event, *counts)
        .outerjoin(Delivery, Delivery.event_id == Event.id)
        .where(Event.app_id == app.id)
        .group_by(Event.id)
        .order_by(Event.created_at.desc())
        .limit(limit)
    )
    if q:
        # ponytail: sequential ILIKE scan; add a pg_trgm index when events reach millions.
        like = f"%{q}%"
        stmt = stmt.where(
            or_(
                Event.event_type.ilike(like),
                Event.idempotency_key.ilike(like),
                cast(Event.id, Text).ilike(like),
                cast(Event.payload, Text).ilike(like),
            )
        )
    if before:
        stmt = stmt.where(Event.created_at < before)
    rows = await session.execute(stmt)
    return [
        {**EventOut.model_validate(e).model_dump(), "pending": p, "delivered": d, "failed": f}
        for e, p, d, f in rows
    ]


@router.post("/{event_id}/resend", status_code=status.HTTP_202_ACCEPTED)
async def resend(
    event_id: uuid.UUID,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> dict[str, int]:
    """Send this event again to every endpoint subscribed to it."""
    event = await session.scalar(
        select(Event).where(Event.id == event_id, Event.app_id == app.id)
    )
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    record(session, request, app.id, "event.resent", str(event_id), type=event.event_type)
    return {"queued": await resend_event(session, event)}
