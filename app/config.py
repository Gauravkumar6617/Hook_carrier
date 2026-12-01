import os
from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables (or a .env file)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge"
    # Optional: rate-limit counters go to Redis instead of Postgres (falls back if it's down).
    redis_url: str = ""
    max_payload_bytes: int = 256 * 1024
    # Protects POST /v1/apps. Empty (the default) or "change-me" turns that route off.
    admin_token: str = ""
    # Encrypts signing secrets and two-factor secrets at rest. Required: any long random
    # string, e.g. `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
    encryption_key: str
    # The public address, for links in emails. Empty: taken from the request.
    public_url: str = ""
    # Each organization may send this many events per second (shared by all API servers).
    ingest_limit_per_second: int = 50
    # Housekeeping: events (and their deliveries) older than this are deleted.
    retention_days: int = 30
    audit_retention_days: int = 365
    # Email (verification, password reset). Without SMTP_HOST, emails are written to the log.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    mail_from: str = "Hook_carrier <no-reply@localhost>"
    # When true, owners must verify their email before creating API keys or invites.
    require_email_verification: bool = False

    # Local development only: lets endpoints use http:// and private IPs.
    allow_insecure_endpoints: bool = False

    # The bundled test server. DEMO_RECEIVER_URL is how the worker reaches it (it's exempt
    # from the SSRF check, exactly that address plus a per-tenant key and nothing else);
    # RECEIVER_PUBLIC_URL is how the browser reaches it.
    demo_receiver_url: str = ""
    receiver_public_url: str = "http://localhost:9000"
    # Single-process mode for free hosting: run the worker and the test server inside the API.
    embedded_worker: bool = False
    embed_receiver: bool = False

    # AI delivery debugger: off unless a key is set.
    anthropic_api_key: str | None = None
    assistant_questions_per_hour: int = 30

    # Delivery worker
    max_attempts: int = 8
    retry_base_seconds: float = 2.0  # backoff: base * 2^(attempt-1), capped at 1h, jittered
    worker_batch_size: int = 20
    lease_seconds: int = 30  # a crashed worker's deliveries become due again after this
    request_timeout_seconds: float = 10.0
    # Circuit breaker: after this many failures in a row, pause the endpoint for the
    # cooldown, then let one probe through; success closes it, failure re-opens it.
    circuit_failure_threshold: int = 10
    circuit_cooldown_seconds: int = 30


    @model_validator(mode="after")
    def _derive(self) -> "Settings":
        # Hosts hand out postgres:// URLs; SQLAlchemy's async driver needs this scheme.
        for prefix in ("postgres://", "postgresql://"):
            if self.database_url.startswith(prefix):
                self.database_url = "postgresql+asyncpg://" + self.database_url[len(prefix):]
        if self.embed_receiver:
            port = os.environ.get("PORT", "8000")
            self.demo_receiver_url = self.demo_receiver_url or f"http://127.0.0.1:{port}/receiver/webhook"
            self.receiver_public_url = "/receiver"
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
