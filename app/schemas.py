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
