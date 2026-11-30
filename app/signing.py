"""Webhook signatures, compatible with the Standard Webhooks spec (standardwebhooks.com).

signature = base64(HMAC-SHA256(secret, f"{webhook-id}.{webhook-timestamp}.{body}"))
sent as:  webhook-signature: v1,<signature>
"""

import base64
import hashlib
import hmac
import secrets
import time
from collections.abc import Mapping

SECRET_PREFIX = "whsec_"


def generate_secret() -> str:
    return SECRET_PREFIX + base64.b64encode(secrets.token_bytes(24)).decode()


def sign(secret: str, msg_id: str, timestamp: int, body: str) -> str:
    key = base64.b64decode(secret.removeprefix(SECRET_PREFIX))
    mac = hmac.new(key, f"{msg_id}.{timestamp}.{body}".encode(), hashlib.sha256).digest()
    return "v1," + base64.b64encode(mac).decode()


def verify(
    secret: str, headers: Mapping[str, str], body: str, tolerance: int = 300, now: int | None = None
) -> bool:
    """What a receiver runs. Rejects bad signatures and replays older than `tolerance` seconds."""
    try:
        msg_id = headers["webhook-id"]
        timestamp = int(headers["webhook-timestamp"])
        signatures = headers["webhook-signature"].split()
    except (KeyError, ValueError):
        return False
    if abs((now or int(time.time())) - timestamp) > tolerance:
        return False
    expected = sign(secret, msg_id, timestamp, body)
    # Several signatures may be sent during secret rotation; any valid one is enough.
    return any(hmac.compare_digest(expected, s) for s in signatures)
