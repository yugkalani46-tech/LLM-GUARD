import secrets
from functools import lru_cache
from typing import List
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "LLM Guard"
    APP_ENV: str = "production"  # development | test | production
    ENGINE_VERSION: str = "2.0.0"
    LOG_LEVEL: str = "INFO"

    # Built-in SQLite by default; PostgreSQL also supported via DATABASE_URL
    DATABASE_URL: str = "sqlite:///./llm_guard.db"

    # Cryptographic secrets
    JWT_SECRET: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # 32-byte URL-safe base64 key (Fernet) for encrypting stored provider credentials
    CREDENTIAL_ENCRYPTION_KEY: str = ""

    # OTP & Email Verification
    OTP_EXPIRY_SECONDS: int = 300
    OTP_MAX_ATTEMPTS: int = 5
    OTP_RESEND_COOLDOWN_SECONDS: int = 60

    EMAIL_PROVIDER: str = "none"  # none | brevo | resend | smtp
    EMAIL_API_KEY: str = ""
    EMAIL_FROM: str = ""
    BREVO_API_KEY: str = ""
    BREVO_SENDER_EMAIL: str = ""
    BREVO_SENDER_NAME: str = "LLM GUARD"
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""

    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000,https://llmsecure-alpha.vercel.app"

    MAX_REQUEST_BYTES: int = 131072  # 128 KB
    RATE_LIMIT_PER_MINUTE: int = 120
    LOGIN_RATE_LIMIT_PER_MINUTE: int = 10
    DEFAULT_FAIL_MODE: str = "closed"  # closed | open
    RAW_CAPTURE_ENABLED: bool = False
    RAW_RETENTION_DAYS: int = 30

    # Default LLM Provider (mock allowed only in development/test)
    LLM_PROVIDER: str = "openai"  # openai | anthropic | gemini | openai_compatible | mock
    ALLOW_MOCK_PROVIDER: bool = False

    @model_validator(mode="after")
    def validate_security_and_db(self) -> "Settings":
        if not self.DATABASE_URL:
            self.DATABASE_URL = "sqlite:///./llm_guard.db"
        if self.DATABASE_URL.startswith("postgres://"):
            self.DATABASE_URL = "postgresql+psycopg://" + self.DATABASE_URL[len("postgres://"):]
        elif self.DATABASE_URL.startswith("postgresql://"):
            self.DATABASE_URL = "postgresql+psycopg://" + self.DATABASE_URL[len("postgresql://"):]

        if not self.JWT_SECRET:
            if self.APP_ENV in ("development", "test"):
                self.JWT_SECRET = secrets.token_urlsafe(48)
            else:
                raise ValueError("JWT_SECRET must be set via environment variable.")
        elif len(self.JWT_SECRET) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters.")

        if not self.CREDENTIAL_ENCRYPTION_KEY:
            if self.APP_ENV in ("development", "test"):
                import base64
                import hashlib
                digest = hashlib.sha256(self.JWT_SECRET.encode("utf-8")).digest()
                self.CREDENTIAL_ENCRYPTION_KEY = base64.urlsafe_b64encode(digest).decode("ascii")
            else:
                raise ValueError("CREDENTIAL_ENCRYPTION_KEY must be set via environment variable.")

        # Strict email provider enforcement in production (no fake fallbacks)
        if self.APP_ENV == "production":
            if self.EMAIL_PROVIDER not in ("brevo", "resend", "smtp"):
                raise ValueError(
                    "Production mode requires a configured EMAIL_PROVIDER (brevo, resend, or smtp)."
                )
            if self.EMAIL_PROVIDER == "brevo" and (not self.BREVO_API_KEY or not self.BREVO_SENDER_EMAIL):
                raise ValueError(
                    "EMAIL_PROVIDER=brevo requires BREVO_API_KEY and BREVO_SENDER_EMAIL in production."
                )
            if self.EMAIL_PROVIDER == "resend" and (not self.EMAIL_API_KEY or not self.EMAIL_FROM):
                raise ValueError(
                    "EMAIL_PROVIDER=resend requires EMAIL_API_KEY and EMAIL_FROM in production."
                )
            if self.EMAIL_PROVIDER == "smtp" and (not self.SMTP_HOST or not self.EMAIL_FROM):
                raise ValueError(
                    "EMAIL_PROVIDER=smtp requires SMTP_HOST and EMAIL_FROM in production."
                )

        return self

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
