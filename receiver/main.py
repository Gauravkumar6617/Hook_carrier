"""Test server ("their server") for the demo. Flaky on purpose.

Each tenant gets its own key in the URL (/webhook/<key>) with its own settings, inbox and
signing secret, so people trying a shared deployment never see each other's webhooks.
Tune it live with PUT /config/<key>: fail_rate (0..1) returns 500s; latency_ms above the
worker's 10 s timeout makes the worker give up *after* we processed the webhook. That's
how real duplicates happen, and why receivers dedupe on webhook-id.
"""

import asyncio
import json
import random
import time
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field

from fastapi import FastAPI, Path, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.signing import verify

Key = Path(pattern=r"^[A-Za-z0-9_-]{8,64}$")
MAX_KEYS = 500  # ponytail: in-memory and per-process; it's a demo server


class Config(BaseModel):
    fail_rate: float = Field(0.0, ge=0, le=1)
    latency_ms: int = Field(0, ge=0, le=30_000)
    secret: str | None = Field(None, max_length=200)  # set it to verify signatures


@dataclass
class Bucket:
    config: Config = field(default_factory=Config)
    inbox: deque = field(default_factory=lambda: deque(maxlen=100))
    processed: Counter = field(default_factory=Counter)  # webhook-id -> times accepted


buckets: OrderedDict[str, Bucket] = OrderedDict()


def bucket(key: str) -> Bucket:
    if key not in buckets:
        buckets[key] = Bucket()
        if len(buckets) > MAX_KEYS:
            buckets.popitem(last=False)
    buckets.move_to_end(key)
    return buckets[key]


app = FastAPI(title="Test webhook server")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.post("/webhook/{key}")
async def webhook(request: Request, key: str = Key) -> Response:
    b = bucket(key)
    body = (await request.body()).decode()
    await asyncio.sleep(b.config.latency_ms / 1000)
    status = 500 if random.random() < b.config.fail_rate else 200
    msg_id = request.headers.get("webhook-id", "?")
    if status == 200:
        b.processed[msg_id] += 1
    try:
        event_type = json.loads(body).get("type")
    except (ValueError, AttributeError):
        event_type = None
    secret = b.config.secret
    b.inbox.appendleft({
        "at": time.time(),
        "id": msg_id,
        "type": event_type,
        "status": status,
        "times_processed": b.processed[msg_id],
        "signature_valid": verify(secret, request.headers, body) if secret else None,
        # Raw material for the dashboard's signature checker.
        "headers": {k: request.headers.get(k) for k in
                    ("webhook-id", "webhook-timestamp", "webhook-signature")},
        "body": body[:8192],
    })
    return Response(status_code=status)


def _public(c: Config) -> dict:
    return {"fail_rate": c.fail_rate, "latency_ms": c.latency_ms,
            "has_secret": c.secret is not None}


@app.get("/config/{key}")
def get_config(key: str = Key) -> dict:
    return _public(bucket(key).config)


@app.put("/config/{key}")
def put_config(update: Config, key: str = Key) -> dict:
    b = bucket(key)
    for name, value in update.model_dump(exclude_unset=True).items():
        setattr(b.config, name, value)
    return _public(b.config)


@app.get("/inbox/{key}")
def get_inbox(key: str = Key) -> list[dict]:
    return list(bucket(key).inbox)


@app.delete("/inbox/{key}", status_code=204)
def clear_inbox(key: str = Key) -> None:
    b = bucket(key)
    b.inbox.clear()
    b.processed.clear()
