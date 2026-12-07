import os
import pytest
from cryptography.fernet import Fernet

from core.config import Settings
from core.errors import AppError
from core.security import decrypt_secret, encrypt_secret, hash_password, validate_external_url, verify_password


def test_argon2id_hashing():
    hashed = hash_password("StrongTestPass123!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("StrongTestPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_provider_credential_encryption_roundtrip(monkeypatch):
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://postgres:x@localhost:5432/llm_guard")
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", key)
    from core.config import get_settings
    get_settings.cache_clear()

    secret = "sk-live-test-credential-99887766"
    ct = encrypt_secret(secret)
    assert ct != secret
    assert decrypt_secret(ct) == secret
    get_settings.cache_clear()


def test_ssrf_blocks_private_and_metadata_urls():
    for bad_url in (
        "http://127.0.0.1:8000/v1",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/v1",
        "https://192.168.1.1/v1",
        "https://localhost/v1",
        "ftp://example.com/v1",
    ):
        with pytest.raises(AppError):
            validate_external_url(bad_url)

    assert validate_external_url("https://api.openai.com/v1") == "https://api.openai.com/v1"


def test_config_rejects_sqlite_and_missing_secrets():
    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="sqlite:///./test.db",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=Fernet.generate_key().decode(),
        )

    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="postgresql+psycopg://postgres:x@localhost:5432/llm_guard",
            JWT_SECRET="",
            CREDENTIAL_ENCRYPTION_KEY=Fernet.generate_key().decode(),
        )
