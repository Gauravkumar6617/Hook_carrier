import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AppCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class AppCreated(BaseModel):
    id: uuid.UUID
    name: str
    api_key: str = Field(description="Shown once. Store it safely; it cannot be retrieved again.")


class EventCreate(BaseModel):
    event_type: str = Field(
        min_length=1, max_length=200, pattern=r"^[a-zA-Z0-9_.\-]+$", examples=["order.paid"]
    )
    payload: dict[str, Any]


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_type: str
    payload: dict[str, Any]
    idempotency_key: str | None
    created_at: datetime


class EventSummary(EventOut):
    pending: int
    delivered: int
    failed: int


class EndpointCreate(BaseModel):
    url: str = Field(max_length=2000, examples=["https://example.com/webhooks"])
    event_types: list[str] = Field(
        default=["*"], min_length=1, description='Event types to receive; "*" means all.'
    )


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    url: str
    event_types: list[str]
    status: str
    created_at: datetime


class EndpointCreated(EndpointOut):
    secret: str = Field(description="Signing secret. Shown once; verify webhooks with it.")


class DeliveryOut(BaseModel):
    id: uuid.UUID
    event_id: uuid.UUID
    event_type: str
    endpoint_id: uuid.UUID
    endpoint_url: str
    status: str
    attempts: int
    next_attempt_at: datetime
    last_status_code: int | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class AttemptOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    status_code: int | None
    error: str | None
    duration_ms: int
    created_at: datetime


class DeliveryDetail(DeliveryOut):
    payload: dict[str, Any]
    attempt_log: list[AttemptOut]


class Stats(BaseModel):
    events: int
    pending: int
    delivered: int
    failed: int
    attempts_last_minute: int
    successes_last_minute: int


class MetricBucket(BaseModel):
    t: datetime
    delivered: int
    failed: int
    p50_ms: float | None
    p95_ms: float | None


class EndpointHealth(BaseModel):
    id: uuid.UUID
    url: str
    event_types: list[str]
    attempts: int
    successes: int
    p50_ms: float | None
    p95_ms: float | None
    last_attempt_at: datetime | None


class AttemptFeedItem(AttemptOut):
    id: uuid.UUID
    delivery_id: uuid.UUID
    delivery_status: str
