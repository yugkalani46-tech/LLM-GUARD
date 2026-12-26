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
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./test.db")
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
    s = Settings(
        APP_ENV="production",
        DATABASE_URL="sqlite:///./llm_guard.db",
        JWT_SECRET="a" * 40,
        CREDENTIAL_ENCRYPTION_KEY=fernet_key,
        EMAIL_PROVIDER="brevo",
        BREVO_API_KEY="xkeysib-test-key",
        BREVO_SENDER_EMAIL="noreply@example.org",
    )
    assert s.is_sqlite is True
    assert len(s.CREDENTIAL_ENCRYPTION_KEY) > 20

    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="sqlite:///./llm_guard.db",
            JWT_SECRET="",
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            EMAIL_PROVIDER="brevo",
            BREVO_API_KEY="xkeysib-test-key",
            BREVO_SENDER_EMAIL="noreply@example.org",
        )

    with pytest.raises(ValueError, match="EMAIL_PROVIDER"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="sqlite:///./llm_guard.db",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            EMAIL_PROVIDER="none",
        )
