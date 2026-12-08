from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "auth-service"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"

    database_url: str = "postgresql+asyncpg://auth:auth@localhost:5432/auth"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret: str = "change-me-to-a-long-random-secret"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 14
    password_setup_token_expire_minutes: int = 15

    otp_pepper: str = "change-me-otp-pepper"
    otp_ttl_seconds: int = 600
    otp_max_attempts: int = 5
    otp_max_sends_per_hour: int = 3

    password_min_length: int = 8
    login_max_failures: int = 5
    login_lock_minutes: int = 15

    cors_origins: str = "http://localhost:3000,http://localhost:5173"

    email_backend: str = "console"
    email_from: str = "noreply@example.com"
    resend_api_key: str = ""

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()