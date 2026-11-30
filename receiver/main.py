"""Mock webhook receiver for the demo and load tests. Flaky on purpose.

Tune it live with PUT /config: fail_rate (0..1) returns 500s, latency_ms > the worker's
10s timeout makes the worker give up *after* we processed it: that's how real
duplicates happen, and why receivers dedupe on webhook-id.
"""

import asyncio
import json
import random
import time
from collections import Counter, deque

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.signing import verify


class Config(BaseModel):
    fail_rate: float = Field(0.0, ge=0, le=1)
    latency_ms: int = Field(0, ge=0, le=30_000)
    secret: str | None = None  # set it to verify signatures


app = FastAPI(title="Mock webhook receiver")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

config = Config()
inbox: deque[dict] = deque(maxlen=100)
processed: Counter[str] = Counter()  # webhook-id -> times we accepted it


@app.post("/webhook")
async def webhook(request: Request) -> Response:
    body = (await request.body()).decode()
    await asyncio.sleep(config.latency_ms / 1000)
    status = 500 if random.random() < config.fail_rate else 200
    msg_id = request.headers.get("webhook-id", "?")
    if status == 200:
        processed[msg_id] += 1
    try:
        event_type = json.loads(body).get("type")
    except (ValueError, AttributeError):
        event_type = None
    inbox.appendleft({
        "at": time.time(),
        "id": msg_id,
        "type": event_type,
        "status": status,
        "times_processed": processed[msg_id],
        "signature_valid": verify(config.secret, request.headers, body) if config.secret else None,
        # Raw material for the dashboard's signature checker.
        "headers": {k: request.headers.get(k) for k in
                    ("webhook-id", "webhook-timestamp", "webhook-signature")},
        "body": body[:8192],
    })
    return Response(status_code=status)


@app.get("/config")
def get_config() -> dict:
    return {"fail_rate": config.fail_rate, "latency_ms": config.latency_ms,
            "has_secret": config.secret is not None}


@app.put("/config")
def put_config(update: Config) -> dict:
    for key, value in update.model_dump(exclude_unset=True).items():
        setattr(config, key, value)
    return get_config()


@app.get("/inbox")
def get_inbox() -> list[dict]:
    return list(inbox)


@app.delete("/inbox", status_code=204)
def clear_inbox() -> None:
    inbox.clear()
    processed.clear()
