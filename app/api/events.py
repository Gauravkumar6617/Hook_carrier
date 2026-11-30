import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import App, Event
from app.schemas import EventCreate, EventOut
from app.security import get_current_app
from app.services.events import IdempotencyConflict, ingest_event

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
    """
    try:
        result = await ingest_event(session, app, body.event_type, body.payload, idempotency_key)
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
