from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables (or a .env file)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://hookforge:hookforge@localhost:5432/hookforge"
    redis_url: str = "redis://localhost:6379/0"
    max_payload_bytes: int = 256 * 1024
    admin_token: str = "change-me"


@lru_cache
def get_settings() -> Settings:
    return Settings()
