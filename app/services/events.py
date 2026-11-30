from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import App, Event


class IdempotencyConflict(Exception):
    """Same Idempotency-Key reused with a different event body."""


@dataclass
class IngestResult:
    event: Event
    replayed: bool  # True when an earlier event with the same key was returned


async def ingest_event(
    session: AsyncSession,
    app: App,
    event_type: str,
    payload: dict[str, Any],
    idempotency_key: str | None,
) -> IngestResult:
    """Store an event exactly once per (app, idempotency_key).

    Uses INSERT ... ON CONFLICT DO NOTHING so two concurrent requests with the
    same key can never create two events: the database decides the winner.
    Week 2: the matching deliveries are inserted in this same transaction (outbox).
    """
    stmt = (
        insert(Event)
        .values(
            app_id=app.id,
            event_type=event_type,
            payload=payload,
            idempotency_key=idempotency_key,
        )
        .returning(Event)
    )
    if idempotency_key is not None:
        stmt = stmt.on_conflict_do_nothing(constraint="uq_events_app_idem")

    event = await session.scalar(stmt)
    if event is not None:
        await session.commit()
        return IngestResult(event=event, replayed=False)

    # Conflict: an event with this key already exists for this app.
    existing = await session.scalar(
        select(Event).where(Event.app_id == app.id, Event.idempotency_key == idempotency_key)
    )
    assert existing is not None  # the conflict guarantees it exists
    if existing.event_type != event_type or existing.payload != payload:
        raise IdempotencyConflict
    return IngestResult(event=existing, replayed=True)
