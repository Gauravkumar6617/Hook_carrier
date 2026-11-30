import uuid
from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.guards import record
from app.models import App, Attempt, Delivery, Endpoint, Event
from app.schemas import (
    AttemptFeedItem,
    AttemptOut,
    DeliveryDetail,
    DeliveryOut,
    MetricBucket,
    Stats,
)
from app.security import get_current_app

router = APIRouter(prefix="/v1", tags=["deliveries"])

_ROW = (
    select(Delivery, Event.event_type, Endpoint.url, Event.payload)
    .join(Event, Event.id == Delivery.event_id)
    .join(Endpoint, Endpoint.id == Delivery.endpoint_id)
)


def _out(d: Delivery, event_type: str, url: str) -> dict:
    return {
        "id": d.id, "event_id": d.event_id, "event_type": event_type,
        "endpoint_id": d.endpoint_id, "endpoint_url": url, "status": d.status,
        "attempts": d.attempts, "next_attempt_at": d.next_attempt_at,
        "last_status_code": d.last_status_code, "last_error": d.last_error,
        "created_at": d.created_at, "updated_at": d.updated_at,
    }


@router.get("/deliveries", response_model=list[DeliveryOut])
async def list_deliveries(
    status_filter: Literal["pending", "delivered", "failed"] | None = Query(None, alias="status"),
    event_id: uuid.UUID | None = None,
    limit: int = Query(50, ge=1, le=200),
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    """Newest first. `status=failed` is the dead-letter queue."""
    q = _ROW.where(Delivery.app_id == app.id).order_by(Delivery.created_at.desc()).limit(limit)
    if status_filter:
        q = q.where(Delivery.status == status_filter)
    if event_id:
        q = q.where(Delivery.event_id == event_id)
    return [_out(d, t, u) for d, t, u, _ in await session.execute(q)]


@router.get("/deliveries/{delivery_id}", response_model=DeliveryDetail)
async def get_delivery(
    delivery_id: uuid.UUID,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> dict:
    row = (
        await session.execute(_ROW.where(Delivery.id == delivery_id, Delivery.app_id == app.id))
    ).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Delivery not found")
    d, event_type, url, payload = row
    attempts = await session.scalars(
        select(Attempt).where(Attempt.delivery_id == d.id).order_by(Attempt.created_at)
    )
    return {**_out(d, event_type, url), "payload": payload, "attempt_log": list(attempts)}


def _requeue(app_id: uuid.UUID):
    return (
        update(Delivery)
        .where(Delivery.app_id == app_id, Delivery.status == "failed")
        .values(status="pending", attempts=0, next_attempt_at=func.now(), updated_at=func.now())
    )


@router.post("/deliveries/{delivery_id}/retry", status_code=status.HTTP_202_ACCEPTED)
async def retry_delivery(
    delivery_id: uuid.UUID,
    request: Request,
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> dict[str, int]:
    """Replay one dead-lettered delivery with a fresh set of attempts."""
    result = await session.execute(_requeue(app.id).where(Delivery.id == delivery_id))
    if result.rowcount == 0:
        raise HTTPException(status_code=409, detail="Only failed deliveries can be retried")
    record(session, request, app.id, "delivery.replayed", str(delivery_id))
    await session.commit()
    return {"requeued": 1}


@router.post("/deliveries/retry-failed", status_code=status.HTTP_202_ACCEPTED)
async def retry_all_failed(
    request: Request,
    app: App = Depends(get_current_app), session: AsyncSession = Depends(get_session)
) -> dict[str, int]:
    """Drain the dead-letter queue: requeue every failed delivery."""
    result = await session.execute(_requeue(app.id))
    if result.rowcount:
        record(session, request, app.id, "deliveries.replayed_all", count=result.rowcount)
    await session.commit()
    return {"requeued": result.rowcount}


@router.get("/stats", response_model=Stats)
async def stats(
    app: App = Depends(get_current_app), session: AsyncSession = Depends(get_session)
) -> Stats:
    by_status = dict(
        (await session.execute(
            select(Delivery.status, func.count())
            .where(Delivery.app_id == app.id)
            .group_by(Delivery.status)
        )).all()
    )
    attempts, successes = (
        await session.execute(
            select(func.count(), func.count().filter(Attempt.error.is_(None)))
            .select_from(Attempt)
            .join(Delivery, Delivery.id == Attempt.delivery_id)
            .where(
                Delivery.app_id == app.id,
                Attempt.created_at > func.now() - timedelta(minutes=1),
            )
        )
    ).one()
    events = await session.scalar(
        select(func.count()).select_from(Event).where(Event.app_id == app.id)
    )
    return Stats(
        events=events,
        pending=by_status.get("pending", 0),
        delivered=by_status.get("delivered", 0),
        failed=by_status.get("failed", 0),
        attempts_last_minute=attempts,
        successes_last_minute=successes,
    )


METRICS = text("""
    SELECT to_timestamp(floor(extract(epoch FROM a.created_at) / :bucket) * :bucket) AS t,
           count(*) FILTER (WHERE a.error IS NULL)     AS delivered,
           count(*) FILTER (WHERE a.error IS NOT NULL) AS failed,
           percentile_cont(0.5)  WITHIN GROUP (ORDER BY a.duration_ms) AS p50_ms,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY a.duration_ms) AS p95_ms
      FROM attempts a JOIN deliveries d ON d.id = a.delivery_id
     WHERE d.app_id = :app_id AND a.created_at > now() - make_interval(secs => :window)
  GROUP BY 1 ORDER BY 1
""")


@router.get("/metrics", response_model=list[MetricBucket])
async def metrics(
    window: int = Query(600, ge=60, le=86_400, description="Seconds of history"),
    bucket: int = Query(10, ge=1, le=3600, description="Seconds per bucket"),
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    """Attempts per time bucket (delivered vs failed) and p50/p95 latency. Empty buckets omitted."""
    rows = await session.execute(
        METRICS, {"app_id": app.id, "window": float(window), "bucket": float(bucket)}
    )
    return [dict(r._mapping) for r in rows]


@router.get("/attempts", response_model=list[AttemptFeedItem])
async def recent_attempts(
    after: datetime | None = Query(None, description="Only attempts made after this time"),
    limit: int = Query(100, ge=1, le=500),
    app: App = Depends(get_current_app),
    session: AsyncSession = Depends(get_session),
) -> list[dict]:
    """Newest attempts first. The dashboard tails this to animate each send."""
    q = (
        select(Attempt, Delivery.status)
        .join(Delivery, Delivery.id == Attempt.delivery_id)
        .where(Delivery.app_id == app.id)
        .order_by(Attempt.created_at.desc())
        .limit(limit)
    )
    if after:
        q = q.where(Attempt.created_at > after)
    return [
        {**AttemptOut.model_validate(a).model_dump(), "id": a.id,
         "delivery_id": a.delivery_id, "delivery_status": st}
        for a, st in await session.execute(q)
    ]
