import json
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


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


class Condition(BaseModel):
    path: str = Field(max_length=200, pattern=r"^[\w.\-]+$", examples=["data.amount"])
    op: Literal["eq", "neq", "gt", "gte", "lt", "lte", "contains", "exists"]
    value: Any = None


def _small_json(v: Any) -> Any:
    if v is not None and len(json.dumps(v)) > 16_384:
        raise ValueError("Template is larger than 16 KB")
    return v


class EndpointSettings(BaseModel):
    """Optional per-endpoint behavior. Omitted fields keep their current value on update."""

    event_types: list[str] | None = Field(None, min_length=1)
    rate_limit_per_second: int | None = Field(None, ge=1, le=10_000)
    filter: list[Condition] | None = Field(None, max_length=20,
                                           description="All must match, or the event is skipped")
    transform: Any = Field(None, description='JSON template, e.g. {"text": "Paid {{data.amount}}"}')

    _check_transform = field_validator("transform")(_small_json)


class EndpointCreate(EndpointSettings):
    url: str = Field(max_length=2000, examples=["https://example.com/webhooks"])
    event_types: list[str] = Field(
        default=["*"], min_length=1, description='Event types to receive; "*" means all.'
    )


class EndpointUpdate(EndpointSettings):
    status: Literal["active", "paused"] | None = None
    reset_circuit: bool = Field(False, description="Close the circuit breaker now")


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    url: str
    event_types: list[str]
    status: str
    rate_limit_per_second: int | None = None
    filter: list[dict[str, Any]] | None = None
    transform: Any = None
    consecutive_failures: int = 0
    circuit_open_until: datetime | None = None
    old_secret_expires_at: datetime | None = None
    created_at: datetime


class EndpointCreated(EndpointOut):
    secret: str = Field(description="Signing secret. Shown once; verify webhooks with it.")


class RotateIn(BaseModel):
    overlap_hours: float = Field(24, ge=0, le=24 * 30,
                                 description="How long the old secret keeps signing too")


class PreviewIn(BaseModel):
    event_type: str = Field(max_length=200)
    payload: dict[str, Any]


class PreviewOut(BaseModel):
    matches: bool
    body: Any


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
    status: str
    rate_limit_per_second: int | None
    consecutive_failures: int
    circuit_open_until: datetime | None
    has_filter: bool
    has_transform: bool
    attempts: int
    successes: int
    p50_ms: float | None
    p95_ms: float | None
    last_attempt_at: datetime | None


class AttemptFeedItem(AttemptOut):
    id: uuid.UUID
    delivery_id: uuid.UUID
    delivery_status: str


# --- people and organizations -------------------------------------------------------

EMAIL = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class SignupIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(max_length=254, pattern=EMAIL)
    password: str = Field(min_length=10, max_length=200)
    org_name: str | None = Field(None, min_length=1, max_length=200)
    invite: str | None = Field(None, max_length=200, description="Join via invite instead")


class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)
    code: str | None = Field(None, max_length=10, description="Two-factor code, when it's on")


class SwitchIn(BaseModel):
    org_id: uuid.UUID


class TokenIn(BaseModel):
    token: str = Field(max_length=200)


class OrgOut(BaseModel):
    id: uuid.UUID
    name: str
    role: str


class Me(BaseModel):
    id: uuid.UUID
    name: str
    email: str
    org: OrgOut
    orgs: list[OrgOut]
    email_verified: bool
    two_factor_enabled: bool


class InviteCreate(BaseModel):
    email: str | None = Field(None, max_length=254, description="Who it's for (a label only)")
    role: Literal["owner", "member"] = "member"


class InviteCreated(BaseModel):
    token: str = Field(description="Shown once. Share the link built from it.")
    role: str
    expires_at: datetime


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100, examples=["Production server"])
    scope: Literal["full", "send"] = Field(
        "full", description='"send" keys can only send events; "full" can use the whole API')
    expires_in_days: int | None = Field(None, ge=1, le=3650, description="Empty: never expires")


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    prefix: str
    scope: str
    expires_at: datetime | None
    last_used_at: datetime | None
    created_at: datetime


class ApiKeyCreated(ApiKeyOut):
    api_key: str = Field(description="Shown once. Use it as `Authorization: Bearer <key>`.")


class RoleIn(BaseModel):
    role: Literal["owner", "member"]


class ConfirmIn(BaseModel):
    confirm: str = Field(max_length=200, description="The organization's exact name")


class PasswordIn(BaseModel):
    password: str = Field(max_length=200)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=10)


class EmailIn(BaseModel):
    email: str = Field(max_length=254)


class ResetIn(BaseModel):
    token: str = Field(max_length=200)
    password: str = Field(min_length=10, max_length=200)


class TwoFactorSetup(BaseModel):
    secret: str = Field(description="Type this into your authenticator app")
    otpauth_uri: str


class SourceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100, examples=["Stripe live"])
    provider: Literal["stripe", "2c2p", "hmac"] = Field(
        description="stripe: Stripe-Signature. 2c2p: PGW v4 JWT payload. hmac: HMAC-SHA256 of "
                    "the body in one header, hex or base64 (GitHub, Shopify and most others).")
    secret: str = Field(min_length=1, max_length=500,
                        description="The provider's signing secret: Stripe's whsec_..., or "
                                    "2C2P's merchant SHA key")
    endpoint_id: uuid.UUID = Field(description="Where verified webhooks are delivered")
    signature_header: str = Field("X-Hub-Signature-256", min_length=1, max_length=100,
                                  description="hmac only: the header carrying the signature")


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    provider: str
    endpoint_id: uuid.UUID
    signature_header: str | None
    created_at: datetime
    url: str = Field("", description="Give this URL to the provider")
