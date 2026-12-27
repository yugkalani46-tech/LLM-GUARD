import socket
import pytest
from cryptography.fernet import Fernet

from core.config import Settings, get_settings
from core.errors import AppError
from core.security import (
    decrypt_secret,
    encrypt_secret,
    hash_password,
    validate_external_url,
    verify_password,
)


def test_argon2id_hashing():
    hashed = hash_password("StrongTestPass123!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongTestPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_provider_credential_encryption_roundtrip(monkeypatch):
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://postgres:test@localhost:5432/llm_guard_test")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", key)
    get_settings.cache_clear()

    secret = "sk-live-test-credential-99887766"
    ct = encrypt_secret(secret)
    assert ct != secret
    assert decrypt_secret(ct) == secret
    get_settings.cache_clear()


def test_ssrf_blocks_private_metadata_credentials_and_ipv4_mapped():
    for bad_url in (
        "http://127.0.0.1:8000/v1",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/v1",
        "https://192.168.1.1/v1",
        "https://100.64.0.1/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://[::1]/v1",
        "https://localhost/v1",
        "https://service.internal/v1",
        "https://printer.local/v1",
        "https://user:pass@api.openai.com/v1",
        "ftp://example.com/v1",
    ):
        with pytest.raises(AppError):
            validate_external_url(bad_url)

    assert validate_external_url("https://api.openai.com/v1") == "https://api.openai.com/v1"


def test_ssrf_blocks_dns_rebinding_and_unresolved_at_request_time(monkeypatch):
    def fake_getaddrinfo_private(_host, _port, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_private)
    with pytest.raises(AppError) as exc:
        validate_external_url("https://rebind.attacker.example/v1", resolve_dns=True)
    assert exc.value.code == "ssrf_blocked"

    def fake_getaddrinfo_fail(_host, _port, **_kwargs):
        raise socket.gaierror("DNS failure")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_fail)
    with pytest.raises(AppError) as exc2:
        validate_external_url("https://nonexistent.example/v1", resolve_dns=True)
    assert exc2.value.code == "ssrf_dns_failed"


def test_config_production_requirements():
    fernet_key = Fernet.generate_key().decode("ascii")
    pg_url = "postgresql+psycopg://postgres:secret@localhost:5432/llm_guard"
    redis_url = "redis://localhost:6379/0"

    s = Settings(
        APP_ENV="production",
        DATABASE_URL=pg_url,
        REDIS_URL=redis_url,
        JWT_SECRET="a" * 40,
        CREDENTIAL_ENCRYPTION_KEY=fernet_key,
        ALLOW_MOCK_PROVIDER=False,
        EMAIL_PROVIDER="brevo",
        BREVO_API_KEY="xkeysib-test-key",
        BREVO_SENDER_EMAIL="noreply@example.org",
    )
    assert s.DATABASE_URL.startswith("postgresql+psycopg://")
    assert len(s.CREDENTIAL_ENCRYPTION_KEY) > 20

    # SQLite must be rejected completely
    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(
            APP_ENV="development",
            DATABASE_URL="sqlite:///./llm_guard.db",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
        )

    # Missing DATABASE_URL must be rejected completely
    with pytest.raises(ValueError, match="DATABASE_URL"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="",
            REDIS_URL=redis_url,
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ALLOW_MOCK_PROVIDER=False,
            EMAIL_PROVIDER="brevo",
            BREVO_API_KEY="xkeysib-test-key",
            BREVO_SENDER_EMAIL="noreply@example.org",
        )

    # Missing REDIS_URL must be rejected in production
    with pytest.raises(ValueError, match="REDIS_URL"):
        Settings(
            APP_ENV="production",
            DATABASE_URL=pg_url,
            REDIS_URL="",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ALLOW_MOCK_PROVIDER=False,
            EMAIL_PROVIDER="brevo",
            BREVO_API_KEY="xkeysib-test-key",
            BREVO_SENDER_EMAIL="noreply@example.org",
        )

    # Invalid REDIS_URL scheme must be rejected
    with pytest.raises(ValueError, match="redis://"):
        Settings(
            APP_ENV="development",
            DATABASE_URL=pg_url,
            REDIS_URL="http://localhost:6379/0",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
        )

    # Brevo SMTP relay key (xsmtpsib-...) must be rejected in production
    with pytest.raises(ValueError, match="xkeysib"):
        Settings(
            APP_ENV="production",
            DATABASE_URL=pg_url,
            REDIS_URL=redis_url,
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ALLOW_MOCK_PROVIDER=False,
            EMAIL_PROVIDER="brevo",
            BREVO_API_KEY="xsmtpsib-not-an-api-v3-key",
            BREVO_SENDER_EMAIL="noreply@example.org",
        )

    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(
            APP_ENV="production",
            DATABASE_URL=pg_url,
            REDIS_URL=redis_url,
            JWT_SECRET="",
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ALLOW_MOCK_PROVIDER=False,
            EMAIL_PROVIDER="brevo",
            BREVO_API_KEY="xkeysib-test-key",
            BREVO_SENDER_EMAIL="noreply@example.org",
        )

    with pytest.raises(ValueError, match="EMAIL_PROVIDER"):
        Settings(
            APP_ENV="production",
            DATABASE_URL=pg_url,
            REDIS_URL=redis_url,
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ALLOW_MOCK_PROVIDER=False,
            EMAIL_PROVIDER="none",
        )
