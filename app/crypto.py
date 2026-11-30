"""Encryption at rest (signing secrets, two-factor secrets) and TOTP two-factor codes.

Encryption: Fernet (AES-128-CBC + HMAC-SHA256) from the `cryptography` package, keyed from
ENCRYPTION_KEY. Stored values look like "enc:v1:<token>"; anything without that prefix is a
legacy plaintext value and is returned as-is, so old rows keep working until rewritten.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from functools import lru_cache
from urllib.parse import quote

from cryptography.fernet import Fernet

from app.config import get_settings

PREFIX = "enc:v1:"


@lru_cache
def _fernet() -> Fernet:
    # Accept any string as the key: hash it to the 32 bytes Fernet needs.
    # ponytail: one key; use MultiFernet with old+new keys when the key itself must rotate.
    raw = hashlib.sha256(get_settings().encryption_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(raw))


def encrypt(value: str) -> str:
    return PREFIX + _fernet().encrypt(value.encode()).decode()


def decrypt(value: str | None) -> str | None:
    if value is None or not value.startswith(PREFIX):
        return value
    return _fernet().decrypt(value[len(PREFIX):].encode()).decode()


# --- TOTP (RFC 6238): what authenticator apps generate ------------------------------------

STEP = 30


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, step: int | None = None) -> str:
    step = int(time.time() // STEP) if step is None else step
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def check_totp(secret: str, code: str, last_step: int | None) -> int | None:
    """The matching time step (±30 s for clock drift), or None. A step at or before
    `last_step` is refused, so a code can't be used twice."""
    now = int(time.time() // STEP)
    for step in (now - 1, now, now + 1):
        fresh = last_step is None or step > last_step
        if fresh and hmac.compare_digest(totp(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, email: str) -> str:
    return (f"otpauth://totp/Hook_carrier:{quote(email)}?secret={secret}"
            f"&issuer=Hook_carrier&algorithm=SHA1&digits=6&period={STEP}")


if __name__ == "__main__":  # RFC 6238 test vector: python -m app.crypto
    rfc_secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp(rfc_secret, 59 // STEP) == "287082"  # RFC lists 94287082 for 8 digits
    assert totp(rfc_secret, 1111111109 // STEP) == "081804"
    print("totp ok")
