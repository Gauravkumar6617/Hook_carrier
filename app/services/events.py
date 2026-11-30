from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, literal, select
from sqlalchemy.dialects.postgresql import UUID, insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import App, Delivery, Endpoint, Event


def _fan_out(event: Event):
    """INSERT one delivery per active endpoint subscribed to this event type."""
    return insert(Delivery).from_select(
        ["app_id", "event_id", "endpoint_id"],
        select(
            literal(event.app_id, UUID(as_uuid=True)),
            literal(event.id, UUID(as_uuid=True)),
            Endpoint.id,
        ).where(
            Endpoint.app_id == event.app_id,
            Endpoint.status == "active",
            Endpoint.event_types.overlap([event.event_type, "*"]),
        ),
    )


async def resend_event(session: AsyncSession, event: Event) -> int:
    """Deliver an event again to every endpoint that matches it now.

    Existing deliveries restart with fresh attempts; endpoints added since the event
    was first sent get a new delivery. Returns how many deliveries were queued.
    """
    stmt = _fan_out(event)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_deliveries_event_endpoint",
        set_={"status": "pending", "attempts": 0, "next_attempt_at": func.now(),
              "updated_at": func.now()},
    )
    result = await session.execute(stmt)
    await session.commit()
    return result.rowcount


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
    The matching deliveries are inserted in the same transaction (outbox pattern):
    an accepted event can never be missing its deliveries, even after a crash.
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
        await session.execute(_fan_out(event))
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
