import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Delivery, Endpoint, Event, Source
from app.rules import envelope, matches


async def fan_out(session: AsyncSession, event: Event, resend: bool = False) -> int:
    """Insert one delivery per active endpoint that subscribes to this event and whose
    filter matches it. With resend=True, existing deliveries restart with fresh attempts.
    Returns how many deliveries were queued.
    """
    if event.source_id:
        # A received webhook (Stripe, GitHub...) goes only to its source's endpoint, never to
        # endpoints subscribed to "*": those are your customers.
        ids = list(await session.scalars(
            select(Source.endpoint_id).where(Source.id == event.source_id)))
    else:
        candidates = await session.execute(
            select(Endpoint.id, Endpoint.filter).where(
                Endpoint.app_id == event.app_id,
                Endpoint.status == "active",
                Endpoint.event_types.overlap([event.event_type, "*"]),
            )
        )
        env = envelope(event.event_type, event.created_at.isoformat(), event.payload)
        ids = [endpoint_id for endpoint_id, rules in candidates if matches(rules, env)]
    if not ids:
        return 0
    stmt = insert(Delivery).values(
        [{"app_id": event.app_id, "event_id": event.id, "endpoint_id": i} for i in ids]
    )
    if resend:
        stmt = stmt.on_conflict_do_update(
            constraint="uq_deliveries_event_endpoint",
            set_={"status": "pending", "attempts": 0, "next_attempt_at": func.now(),
                  "updated_at": func.now()},
        )
    else:
        stmt = stmt.on_conflict_do_nothing(constraint="uq_deliveries_event_endpoint")
    await session.execute(stmt)
    return len(ids)


async def resend_event(session: AsyncSession, event: Event) -> int:
    """Deliver an event again to every endpoint that matches it now."""
    queued = await fan_out(session, event, resend=True)
    await session.commit()
    return queued


class IdempotencyConflict(Exception):
    """Same Idempotency-Key reused with a different event body."""


@dataclass
class IngestResult:
    event: Event
    replayed: bool  # True when an earlier event with the same key was returned


async def ingest_event(
    session: AsyncSession,
    app_id: uuid.UUID,
    event_type: str,
    payload: dict[str, Any],
    idempotency_key: str | None,
    source_id: uuid.UUID | None = None,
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
            app_id=app_id,
            event_type=event_type,
            payload=payload,
            idempotency_key=idempotency_key,
            source_id=source_id,
        )
        .returning(Event)
    )
    if idempotency_key is not None:
        stmt = stmt.on_conflict_do_nothing(constraint="uq_events_app_idem")

    event = await session.scalar(stmt)
    if event is not None:
        await fan_out(session, event)
        await session.commit()
        return IngestResult(event=event, replayed=False)

    # Conflict: an event with this key already exists for this app.
    existing = await session.scalar(
        select(Event).where(Event.app_id == app_id, Event.idempotency_key == idempotency_key)
    )
    assert existing is not None  # the conflict guarantees it exists
    if existing.event_type != event_type or existing.payload != payload:
        raise IdempotencyConflict
    return IngestResult(event=existing, replayed=True)
