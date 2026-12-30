import base64
import hashlib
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
    APP_VERSION: str = "2.4.0"
    APP_ENV: str = "production"  # development | test | production
    ENGINE_VERSION: str = "2.0.0"
    LOG_LEVEL: str = "INFO"

    # PostgreSQL ONLY (no SQLite support or fallback)
    DATABASE_URL: str = ""

    # Cryptographic secrets
    JWT_SECRET: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # 32-byte URL-safe base64 key (Fernet) for encrypting stored provider credentials
    CREDENTIAL_ENCRYPTION_KEY: str = ""

    # OTP & Email Verification (Brevo Transactional API v3 ONLY)
    OTP_EXPIRY_SECONDS: int = 300
    OTP_MAX_ATTEMPTS: int = 5
    OTP_RESEND_COOLDOWN_SECONDS: int = 60

    EMAIL_PROVIDER: str = "brevo"  # brevo | none (none permitted only in test/development)
    BREVO_API_KEY: str = ""
    BREVO_SENDER_EMAIL: str = ""
    BREVO_SENDER_NAME: str = "LLM GUARD"

    # Shared rate limiting (optional Redis URL for multi-instance deployments)
    REDIS_URL: str = ""
    TRUSTED_PROXY_IPS: str = ""

    CORS_ORIGINS: str = "http://localhost:3000,http://127.0.0.1:3000"

    MAX_REQUEST_BYTES: int = 131072  # 128 KB
    ENABLE_API_DOCS: bool | None = None  # Defaults True in dev/test, False in production
    RATE_LIMIT_PER_MINUTE: int = 120
    LOGIN_RATE_LIMIT_PER_MINUTE: int = 10
    DEFAULT_FAIL_MODE: str = "closed"  # closed | open
    RAW_CAPTURE_ENABLED: bool = False
    RAW_RETENTION_DAYS: int = 30

    # Default LLM Provider (mock allowed only in development/test)
    LLM_PROVIDER: str = "openai"  # openai | anthropic | gemini | openai_compatible | mock
    ALLOW_MOCK_PROVIDER: bool = False

    # Multilingual translation-assisted security inspection (optional; pluggable, zero paid billing required)
    # Providers: none | libretranslate | small100 | m2m100 | indictrans2 | nllb200 | openai_compatible | google
    TRANSLATION_PROVIDER: str = "none"
    # Optional comma-separated self-hosted fallback engine list (e.g. "small100,libretranslate")
    TRANSLATION_FALLBACK_PROVIDERS: str = ""
    TRANSLATION_API_URL: str = ""
    TRANSLATION_API_KEY: str = ""
    TRANSLATION_MODEL: str = ""
    TRANSLATION_TIMEOUT_SECONDS: float = 5.0
    # Allow ONLY the exact hostname in TRANSLATION_API_URL to resolve to RFC1918/.internal
    # (for self-hosted Docker Compose / Railway private networking; NEVER affects LLM providers).
    TRANSLATION_ALLOW_PRIVATE_HOSTS: bool = False
    # License guardrail: NLLB-200 is CC-BY-NC-4.0 (non-commercial research/eval only).
    ALLOW_NONCOMMERCIAL_TRANSLATION_MODEL: bool = False
    # Max segments translated independently on mixed-language prompts (DoS bound)
    TRANSLATION_MAX_SEGMENTS: int = 8
    # Failure policy when a CONFIGURED translator fails/times out/truncates: review | block
    TRANSLATION_FAILURE_MODE: str = "review"
    # Policy when TRANSLATION_PROVIDER=none and non-English/mixed input arrives:
    # degraded_local | review | block
    TRANSLATION_UNCONFIGURED_MODE: str = "degraded_local"

    @model_validator(mode="after")
    def validate_security_and_db(self) -> "Settings":
        db_url = (self.DATABASE_URL or "").strip()
        if not db_url:
            raise ValueError(
                "DATABASE_URL must be set to a valid PostgreSQL URL (postgresql:// or postgresql+psycopg://). "
                "SQLite is not supported."
            )
        if db_url.startswith("postgres://"):
            self.DATABASE_URL = "postgresql+psycopg://" + db_url[len("postgres://"):]
        elif db_url.startswith("postgresql://"):
            self.DATABASE_URL = "postgresql+psycopg://" + db_url[len("postgresql://"):]
        elif db_url.startswith("postgresql+psycopg://"):
            self.DATABASE_URL = db_url
        else:
            raise ValueError(
                "Unsupported DATABASE_URL scheme. Only PostgreSQL (postgresql:// or postgresql+psycopg://) "
                "is supported; SQLite is not supported."
            )

        if not self.JWT_SECRET:
            if self.APP_ENV in ("development", "test"):
                self.JWT_SECRET = secrets.token_urlsafe(48)
            else:
                raise ValueError("JWT_SECRET must be set via environment variable.")
        elif len(self.JWT_SECRET) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters.")

        if not self.CREDENTIAL_ENCRYPTION_KEY:
            if self.APP_ENV in ("development", "test"):
                digest = hashlib.sha256(self.JWT_SECRET.encode("utf-8")).digest()
                self.CREDENTIAL_ENCRYPTION_KEY = base64.urlsafe_b64encode(digest).decode("ascii")
            else:
                raise ValueError("CREDENTIAL_ENCRYPTION_KEY must be set via environment variable.")

        # Validate Redis URL scheme whenever provided
        redis_url = (self.REDIS_URL or "").strip()
        if redis_url:
            if not (redis_url.startswith("redis://") or redis_url.startswith("rediss://")):
                raise ValueError("REDIS_URL must start with redis:// or rediss://.")
            self.REDIS_URL = redis_url

        # Validate multilingual translation configuration
        t_prov = (self.TRANSLATION_PROVIDER or "none").strip().lower()
        allowed_t_provs = (
            "none",
            "libretranslate",
            "small100",
            "m2m100",
            "indictrans2",
            "nllb200",
            "openai_compatible",
            "google",
        )
        if t_prov not in allowed_t_provs:
            raise ValueError(
                f"TRANSLATION_PROVIDER must be one of: {', '.join(allowed_t_provs)}."
            )
        self.TRANSLATION_PROVIDER = t_prov
        t_fail = (self.TRANSLATION_FAILURE_MODE or "review").strip().lower()
        if t_fail not in ("review", "block"):
            raise ValueError("TRANSLATION_FAILURE_MODE must be 'review' or 'block'.")
        self.TRANSLATION_FAILURE_MODE = t_fail
        t_unconf = (self.TRANSLATION_UNCONFIGURED_MODE or "degraded_local").strip().lower()
        if t_unconf not in ("degraded_local", "review", "block"):
            raise ValueError(
                "TRANSLATION_UNCONFIGURED_MODE must be 'degraded_local', 'review', or 'block'."
            )
        self.TRANSLATION_UNCONFIGURED_MODE = t_unconf
        self.TRANSLATION_TIMEOUT_SECONDS = max(0.5, min(30.0, float(self.TRANSLATION_TIMEOUT_SECONDS)))
        self.TRANSLATION_MAX_SEGMENTS = max(1, min(16, int(self.TRANSLATION_MAX_SEGMENTS)))
        if t_prov in ("libretranslate", "small100", "m2m100", "indictrans2", "nllb200") and not (self.TRANSLATION_API_URL or "").strip():
            raise ValueError(f"TRANSLATION_API_URL is required when TRANSLATION_PROVIDER={t_prov}.")
        if t_prov == "nllb200" and self.APP_ENV == "production" and not self.ALLOW_NONCOMMERCIAL_TRANSLATION_MODEL:
            raise ValueError(
                "NLLB-200 uses CC-BY-NC-4.0 (non-commercial research/evaluation only). "
                "Use small100 (CC-BY-4.0), m2m100 (MIT), or indictrans2 (MIT) in production, "
                "or explicitly set ALLOW_NONCOMMERCIAL_TRANSLATION_MODEL=true for non-commercial use."
            )
        if t_prov == "google" and not (self.TRANSLATION_API_KEY or "").strip():
            raise ValueError("TRANSLATION_API_KEY is required when TRANSLATION_PROVIDER=google.")
        if t_prov == "openai_compatible" and (
            not (self.TRANSLATION_API_URL or "").strip() or not (self.TRANSLATION_MODEL or "").strip()
        ):
            raise ValueError(
                "TRANSLATION_API_URL and TRANSLATION_MODEL are required when "
                "TRANSLATION_PROVIDER=openai_compatible."
            )

        # Strict Brevo-only email provider & mandatory Redis enforcement in production
        if self.APP_ENV == "production":
            if self.ALLOW_MOCK_PROVIDER:
                raise ValueError("ALLOW_MOCK_PROVIDER must be false in production.")
            if not self.REDIS_URL:
                raise ValueError("Production mode requires REDIS_URL for distributed rate limiting.")
            if self.EMAIL_PROVIDER != "brevo":
                raise ValueError("Production mode requires EMAIL_PROVIDER=brevo.")
            if not self.BREVO_API_KEY or not self.BREVO_SENDER_EMAIL:
                raise ValueError("Production mode requires BREVO_API_KEY and BREVO_SENDER_EMAIL.")
            if self.BREVO_API_KEY.startswith("xsmtpsib-"):
                raise ValueError(
                    "BREVO_API_KEY must be a Brevo Transactional API v3 key (xkeysib-...), "
                    "not an SMTP relay key (xsmtpsib-...)."
                )

        return self

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def trusted_proxy_list(self) -> set[str]:
        return {ip.strip() for ip in self.TRUSTED_PROXY_IPS.split(",") if ip.strip()}

    @property
    def api_docs_enabled(self) -> bool:
        if self.ENABLE_API_DOCS is not None:
            return bool(self.ENABLE_API_DOCS)
        return self.APP_ENV != "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
