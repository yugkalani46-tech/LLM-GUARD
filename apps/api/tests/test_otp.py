from datetime import datetime, timedelta, timezone
import os
import uuid
import pytest
from cryptography.fernet import Fernet

from core.config import Settings, get_settings
from core.errors import AppError
from core.security import issue_otp_token, verify_otp_token


def test_production_refuses_dev_otp_and_missing_email_provider():
    fernet_key = Fernet.generate_key().decode()
    with pytest.raises(ValueError, match="ENABLE_DEV_OTP"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="postgresql+psycopg://postgres:x@localhost:5432/llm_guard",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ENABLE_DEV_OTP=True,
            EMAIL_PROVIDER="resend",
            EMAIL_API_KEY="re_test_key",
            EMAIL_FROM="noreply@example.org",
        )

    with pytest.raises(ValueError, match="EMAIL_PROVIDER"):
        Settings(
            APP_ENV="production",
            DATABASE_URL="postgresql+psycopg://postgres:x@localhost:5432/llm_guard",
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ENABLE_DEV_OTP=False,
            EMAIL_PROVIDER="none",
        )


def test_otp_dev_mode_vs_prod_mode_generation(monkeypatch):
    from core.security import generate_otp_code

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_PROVIDER", "none")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://postgres:x@localhost:5432/llm_guard")
    monkeypatch.setenv("JWT_SECRET", "a" * 40)
    monkeypatch.setenv("CREDENTIAL_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENABLE_DEV_OTP", "true")
    monkeypatch.setenv("DEV_OTP_CODE", "123456")
    get_settings.cache_clear()
    assert generate_otp_code() == "123456"

    # In test/production (non-development), fixed dev OTP is never used even if ENABLE_DEV_OTP=true
    monkeypatch.setenv("APP_ENV", "test")
    get_settings.cache_clear()
    codes = {generate_otp_code() for _ in range(5)}
    assert all(c.isdigit() and len(c) == 6 for c in codes)
    assert len(codes) > 1
    get_settings.cache_clear()


@pytest.mark.skipif(
    os.environ.get("LIVE_PG_TEST") != "1",
    reason="Set LIVE_PG_TEST=1 with live PostgreSQL DATABASE_URL to run DB OTP tests.",
)
def test_otp_full_security_lifecycle(monkeypatch):
    from fastapi.testclient import TestClient
    from core.database import SessionLocal
    from core.middleware import login_rate_limiter
    from main import app
    from models.entities import User, VerificationToken

    login_rate_limiter._hits.clear()
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("ENABLE_DEV_OTP", "true")
    monkeypatch.setenv("DEV_OTP_CODE", "123456")
    monkeypatch.setenv("EMAIL_PROVIDER", "none")
    get_settings.cache_clear()

    email = f"otp-{uuid.uuid4().hex[:8]}@example.org"
    with TestClient(app) as client:
        # 1. Signup creates unverified user and never exposes OTP in response
        reg = client.post(
            "/v1/auth/register",
            json={"email": email, "name": "OTP Tester", "password": "StrongPassword123!"},
        )
        assert reg.status_code == 201
        reg_json = reg.json()
        assert reg_json["requires_verification"] is True
        assert "123456" not in str(reg_json)
        assert "access_token" not in reg_json

        # 2. Unverified account cannot log in
        blocked_login = client.post(
            "/v1/auth/login",
            json={"email": email, "password": "StrongPassword123!"},
        )
        assert blocked_login.status_code == 403
        assert blocked_login.json()["error"]["code"] == "email_not_verified"

        # 3. Resend cooldown (60s) blocks immediate resend
        resend = client.post("/v1/auth/resend-otp", json={"email": email, "purpose": "email_verify"})
        assert resend.status_code == 429
        assert resend.json()["error"]["code"] == "otp_cooldown"

        # 4. Arbitrary OTP rejected, and 5 failed attempts lock out that OTP
        for attempt in range(5):
            bad = client.post("/v1/auth/verify-email", json={"email": email, "otp": "999999"})
            if attempt < 4:
                assert bad.status_code == 400
            else:
                assert bad.status_code == 429
                assert bad.json()["error"]["code"] == "otp_max_attempts"

        # Even the valid code fails now because that OTP was invalidated after 5 attempts
        locked = client.post("/v1/auth/verify-email", json={"email": email, "otp": "123456"})
        assert locked.status_code == 400

        # 5. Issue a fresh OTP directly (bypassing 60s wait in DB) and test expiry rejection
        login_rate_limiter._hits.clear()
        with SessionLocal() as db:
            user = db.query(User).filter(User.email == email).first()
            assert user is not None
            # Backdate prior token so cooldown passes, issue new one, then expire it
            db.query(VerificationToken).filter(VerificationToken.user_id == user.id).update(
                {"created_at": datetime.now(timezone.utc) - timedelta(seconds=120)}
            )
            db.commit()
            issue_otp_token(db, user.id, "email_verify")
            db.query(VerificationToken).filter(
                VerificationToken.user_id == user.id,
                VerificationToken.used_at.is_(None),
            ).update({"expires_at": datetime.now(timezone.utc) - timedelta(seconds=10)})
            db.commit()

        exp_resp = client.post("/v1/auth/verify-email", json={"email": email, "otp": "123456"})
        assert exp_resp.status_code == 400
        assert exp_resp.json()["error"]["code"] == "expired_otp"

        # 6. Issue valid OTP -> verify -> account activated -> reuse rejected -> login succeeds
        with SessionLocal() as db:
            user = db.query(User).filter(User.email == email).first()
            db.query(VerificationToken).filter(VerificationToken.user_id == user.id).update(
                {"created_at": datetime.now(timezone.utc) - timedelta(seconds=120)}
            )
            db.commit()
            issue_otp_token(db, user.id, "email_verify")
            db.commit()

        ok = client.post("/v1/auth/verify-email", json={"email": email, "otp": "123456"})
        assert ok.status_code == 200
        assert ok.json()["email_verified"] is True

        # Reuse of same OTP must fail
        reuse = client.post("/v1/auth/verify-email", json={"email": email, "otp": "123456"})
        assert reuse.status_code == 400

        # Login now succeeds
        login_ok = client.post(
            "/v1/auth/login",
            json={"email": email, "password": "StrongPassword123!"},
        )
        assert login_ok.status_code == 200
        assert "access_token" in login_ok.json()

    get_settings.cache_clear()


def test_brevo_provider_fails_securely_when_missing_or_unauthorized(monkeypatch):
    from services.email_service import BrevoEmailProvider, get_email_provider

    # Missing key in brevo mode raises 500 email_provider_not_configured
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_PROVIDER", "brevo")
    monkeypatch.setenv("BREVO_API_KEY", "")
    monkeypatch.setenv("BREVO_SENDER_EMAIL", "sender@example.org")
    get_settings.cache_clear()
    with pytest.raises(AppError) as exc:
        get_email_provider()
    assert exc.value.status_code == 500
    assert exc.value.code == "email_provider_not_configured"

    # Unauthorized key (401 from Brevo) raises 502 email_delivery_failed (never falls back to dev OTP)
    import httpx
    from services import email_service

    class FakeResp:
        is_success = False
        status_code = 401
        def json(self):
            return {"message": "Key not found", "code": "unauthorized"}

    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: FakeResp())
    prov = BrevoEmailProvider("bad-key", "sender@example.org", "LLM GUARD")
    with pytest.raises(AppError) as exc2:
        prov.send_otp("user@example.org", "654321", "email_verify")
    assert exc2.value.status_code == 502
    assert exc2.value.code == "email_delivery_failed"
    get_settings.cache_clear()
