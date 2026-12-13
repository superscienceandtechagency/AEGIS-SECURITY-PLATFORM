from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    app_port: int = 8000
    database_url: str = "sqlite+pysqlite:///./aegis.db"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str = Field(min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    cors_origins: str = "http://127.0.0.1:5174,http://localhost:5174"
    admin_email: str | None = None
    admin_password: str | None = None
    nuclei_bin: str = "nuclei"
    nuclei_timeout_seconds: int = 300

    @field_validator("jwt_secret")
    @classmethod
    def reject_placeholder_jwt_secret(cls, value: str) -> str:
        if value.lower().startswith(("replace-with-", "change-me", "local-development-")):
            raise ValueError("JWT_SECRET must be replaced with a unique random secret")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
