from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables (or a .env file)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge"
    max_payload_bytes: int = 256 * 1024
    admin_token: str = "change-me"

    # Local demo only: lets endpoints use http:// and private IPs (the mock receiver).
    allow_insecure_endpoints: bool = False

    # Delivery worker
    max_attempts: int = 8
    retry_base_seconds: float = 2.0  # backoff: base * 2^(attempt-1), capped at 1h, jittered
    worker_batch_size: int = 20
    lease_seconds: int = 30  # a crashed worker's deliveries become due again after this
    request_timeout_seconds: float = 10.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
