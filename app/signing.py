"""Webhook signatures, compatible with the Standard Webhooks spec (standardwebhooks.com).

signature = base64(HMAC-SHA256(secret, f"{webhook-id}.{webhook-timestamp}.{body}"))
sent as:  webhook-signature: v1,<signature>
"""

import base64
import hashlib
import hmac
import json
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


# --- inbound: checking webhooks that providers send to /in/{source} -----------------------


def verify_stripe(
    secret: str, header: str, body: bytes, tolerance: int = 300, now: int | None = None
) -> bool:
    """Stripe-Signature: `t=<ts>,v1=<hex>[,v1=...]`, an HMAC-SHA256 of `<ts>.<body>` keyed with
    the whole whsec_ secret. Rejects bad signatures and replays older than `tolerance`."""
    parts = [p.split("=", 1) for p in header.split(",") if "=" in p]
    ts = next((v for k, v in parts if k == "t"), "")
    if not ts.isdigit() or abs((now or int(time.time())) - int(ts)) > tolerance:
        return False
    expected = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return any(k == "v1" and hmac.compare_digest(expected.encode(), v.encode()) for k, v in parts)


def verify_hmac(secret: str, header: str, body: bytes) -> bool:
    """A plain HMAC-SHA256 of the body, in hex (GitHub sends `sha256=<hex>`) or base64 (Shopify)."""
    mac = hmac.new(secret.encode(), body, hashlib.sha256).digest()
    given = header.strip().removeprefix("sha256=").encode()
    return hmac.compare_digest(mac.hex().encode(), given) or \
        hmac.compare_digest(base64.b64encode(mac), given)


def verify_2c2p(secret: str, token: str) -> dict | None:
    """2C2P PGW v4 posts `{"payload": "<JWT>"}`, HS256-signed with the merchant SHA key.
    Returns the claims if the signature matches, else None. The JWT header is never trusted:
    we always compute HS256 ourselves, so an `alg` swap can't get around the check."""
    try:
        head, claims, sig = token.split(".")
        mac = hmac.new(secret.encode(), f"{head}.{claims}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"="), sig.encode()):
            return None
        decoded = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))
    except (ValueError, UnicodeEncodeError):
        return None
    return decoded if isinstance(decoded, dict) else None
