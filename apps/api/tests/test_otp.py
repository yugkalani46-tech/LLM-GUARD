from datetime import datetime, timedelta, timezone
import os
import uuid

import pytest
from cryptography.fernet import Fernet

os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://postgres:postgres@localhost:5432/llm_guard_test")
os.environ["APP_ENV"] = "test"
os.environ["ALLOW_MOCK_PROVIDER"] = "true"

from fastapi.testclient import TestClient  # noqa: E402
from core.config import Settings, get_settings  # noqa: E402
from core.database import Base, SessionLocal, engine  # noqa: E402
from core.errors import AppError  # noqa: E402
from core.middleware import login_rate_limiter  # noqa: E402
from core.security import generate_otp_code  # noqa: E402
from main import app  # noqa: E402
from models.entities import User  # noqa: E402
from services.email_service import BrevoEmailProvider, deliver_otp, get_email_provider, set_test_outbox_hook  # noqa: E402


def test_otp_generation_is_unpredictable_and_never_hardcoded():
    codes = {generate_otp_code() for _ in range(10)}
    assert all(c.isdigit() and len(c) == 6 for c in codes)
    assert len(codes) > 1


def test_production_requires_configured_email_provider():
    fernet_key = Fernet.generate_key().decode()
    pg_url = "postgresql+psycopg://postgres:secret@localhost:5432/llm_guard"
    redis_url = "redis://localhost:6379/0"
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

    with pytest.raises(ValueError, match="BREVO_API_KEY"):
        Settings(
            APP_ENV="production",
            DATABASE_URL=pg_url,
            REDIS_URL=redis_url,
            JWT_SECRET="a" * 40,
            CREDENTIAL_ENCRYPTION_KEY=fernet_key,
            ALLOW_MOCK_PROVIDER=False,
            EMAIL_PROVIDER="brevo",
            BREVO_API_KEY="",
            BREVO_SENDER_EMAIL="noreply@example.org",
        )


def test_brevo_provider_delivers_and_fails_securely(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://postgres:test@localhost:5432/llm_guard_test")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_PROVIDER", "brevo")
    monkeypatch.setenv("BREVO_API_KEY", "")
    monkeypatch.setenv("BREVO_SENDER_EMAIL", "sender@example.org")
    get_settings.cache_clear()
    with pytest.raises(AppError) as exc:
        get_email_provider()
    assert exc.value.status_code == 503
    assert exc.value.code == "email_service_unavailable"
    assert "BREVO_API_KEY" not in exc.value.message
    assert "EMAIL_PROVIDER" not in exc.value.message

    # SMTP relay key (xsmtpsib-) rejected with safe user-facing error
    smtp_key_prov = BrevoEmailProvider("xsmtpsib-relay-not-v3", "sender@example.org", "LLM GUARD")
    with pytest.raises(AppError) as smtp_exc:
        smtp_key_prov.send_otp("user@example.org", "654321", "email_verify")
    assert smtp_exc.value.status_code == 503
    assert smtp_exc.value.code == "email_service_unavailable"
    assert "xsmtpsib" not in smtp_exc.value.message

    import services.email_service as email_mod

    class _FakePinnedClient:
        def __init__(self, handler):
            self._handler = handler

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def post(self, *args, **kwargs):
            return self._handler(*args, **kwargs)

    # Unauthorized response from Brevo raises 502 with safe user-facing error
    class Fake401:
        is_success = False
        status_code = 401

        def json(self):
            return {"message": "Key not found", "code": "unauthorized"}

    monkeypatch.setattr(email_mod, "create_pinned_client", lambda **_kw: _FakePinnedClient(lambda *a, **kw: Fake401()))
    prov = BrevoEmailProvider("xkeysib-bad-key", "sender@example.org", "LLM GUARD")
    with pytest.raises(AppError) as exc2:
        prov.send_otp("user@example.org", "654321", "email_verify")
    assert exc2.value.status_code == 502
    assert exc2.value.code == "email_delivery_failed"
    assert "BREVO" not in exc2.value.message

    # Successful Brevo 201 delivery sends proper headers & payload and returns messageId
    captured = {}

    class Fake201:
        is_success = True
        status_code = 201

        def json(self):
            return {"messageId": "<msg-123@brevo.test>"}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["headers"] = kwargs.get("headers")
        captured["json"] = kwargs.get("json")
        return Fake201()

    monkeypatch.setattr(email_mod, "create_pinned_client", lambda **_kw: _FakePinnedClient(fake_post))
    msg_id = prov.send_otp("user@example.org", "654321", "email_verify")
    assert msg_id == "<msg-123@brevo.test>"
    assert captured["url"] == "https://api.brevo.com/v3/smtp/email"
    assert captured["headers"]["api-key"] == "xkeysib-bad-key"
    assert "654321" in captured["json"]["textContent"]

    # Non-test environment without configured provider fails securely with safe error
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_PROVIDER", "none")
    get_settings.cache_clear()
    with pytest.raises(AppError) as exc3:
        deliver_otp("user@example.org", "654321", "email_verify")
    assert exc3.value.code == "email_service_unavailable"
    assert "EMAIL_PROVIDER" not in exc3.value.message

    monkeypatch.setenv("APP_ENV", "test")
    get_settings.cache_clear()


def test_full_otp_registration_verification_lockout_expiry_and_reset_separation(monkeypatch):
    Base.metadata.create_all(bind=engine)
    login_rate_limiter.reset()
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("EMAIL_PROVIDER", "none")
    get_settings.cache_clear()

    sent_otps: list[tuple[str, str, str]] = []
    set_test_outbox_hook(lambda email, otp, purpose: sent_otps.append((email, otp, purpose)))

    email = f"otp-{uuid.uuid4().hex[:8]}@example.org"
    try:
        with TestClient(app) as client:
            # 1. Register stores pending signup ONLY — NO account or workspace created yet!
            reg = client.post(
                "/v1/auth/register",
                json={"email": email, "name": "OTP User", "password": "StrongPassword123!"},
            )
            assert reg.status_code == 201, reg.text
            reg_data = reg.json()
            assert reg_data["requires_verification"] is True
            assert reg_data["account_created"] is False
            assert "access_token" not in reg_data
            assert "refresh_token" not in reg_data
            assert "lg_access_token" not in client.cookies

            assert len(sent_otps) == 1
            first_otp = sent_otps[-1][1]
            assert first_otp not in str(reg_data)

            # Verify NO User row exists before OTP verification, and pending OTP is hashed
            from core.pending_reg import get_pending_registration_snapshot, _test_mutate_pending_registration

            with SessionLocal() as db:
                assert db.query(User).filter(User.email == email).first() is None
            snap = get_pending_registration_snapshot(email)
            assert snap is not None
            assert snap["otp_hash"] != first_otp
            assert len(snap["otp_hash"]) == 64
            assert "StrongPassword123!" not in str(snap)

            # 2. Cannot log in before OTP verification (account does not exist yet)
            unverified_login = client.post(
                "/v1/auth/login",
                json={"email": email, "password": "StrongPassword123!"},
            )
            assert unverified_login.status_code == 401

            # 3. Password reset flow is separated from pending signup
            forgot_unverified = client.post("/v1/auth/forgot-password", json={"email": email})
            assert forgot_unverified.status_code == 200
            assert len(sent_otps) == 1  # No password_reset OTP issued

            # Using email_verify OTP on reset-password fails
            cross_flow = client.post(
                "/v1/auth/reset-password",
                json={"email": email, "otp": first_otp, "new_password": "AnotherPassword123!"},
            )
            assert cross_flow.status_code == 400

            # 4. Resend cooldown (60s) blocks immediate resend
            resend_early = client.post("/v1/auth/resend-otp", json={"email": email, "purpose": "email_verify"})
            assert resend_early.status_code == 429
            assert resend_early.json()["error"]["code"] == "otp_cooldown"

            # 5. Max verification attempts (5) deletes pending signup — still NO User row!
            login_rate_limiter.reset()
            wrong_otp = "000000" if first_otp != "000000" else "111111"
            for attempt in range(5):
                bad = client.post("/v1/auth/verify-email", json={"email": email, "otp": wrong_otp})
                if attempt < 4:
                    assert bad.status_code == 400
                else:
                    assert bad.status_code == 429
                    assert bad.json()["error"]["code"] == "otp_max_attempts"

            locked = client.post("/v1/auth/verify-email", json={"email": email, "otp": first_otp})
            assert locked.status_code == 400
            with SessionLocal() as db:
                assert db.query(User).filter(User.email == email).first() is None

            # 6. Re-register -> test expiration leaves NO User row
            login_rate_limiter.reset()
            reg2 = client.post(
                "/v1/auth/register",
                json={"email": email, "name": "OTP User", "password": "StrongPassword123!"},
            )
            assert reg2.status_code == 201
            expired_otp = sent_otps[-1][1]
            assert _test_mutate_pending_registration(email, {"expires_at": (datetime.now(timezone.utc) - timedelta(seconds=5)).timestamp()})

            exp_resp = client.post("/v1/auth/verify-email", json={"email": email, "otp": expired_otp})
            assert exp_resp.status_code == 400
            assert exp_resp.json()["error"]["code"] == "expired_otp"
            with SessionLocal() as db:
                assert db.query(User).filter(User.email == email).first() is None

            # 7. Re-register -> resend after cooldown -> verify -> account created! -> reuse rejected -> login succeeds
            login_rate_limiter.reset()
            reg3 = client.post(
                "/v1/auth/register",
                json={"email": email, "name": "OTP User", "password": "StrongPassword123!"},
            )
            assert reg3.status_code == 201
            assert _test_mutate_pending_registration(email, {"created_at": (datetime.now(timezone.utc) - timedelta(seconds=120)).timestamp()})

            resend_ok = client.post("/v1/auth/resend-otp", json={"email": email, "purpose": "email_verify"})
            assert resend_ok.status_code == 200
            valid_otp = sent_otps[-1][1]

            ver_ok = client.post("/v1/auth/verify-email", json={"email": email, "otp": valid_otp})
            assert ver_ok.status_code == 200
            assert ver_ok.json()["email_verified"] is True
            assert ver_ok.json()["account_created"] is True

            # NOW User exists and is verified
            with SessionLocal() as db:
                created_user = db.query(User).filter(User.email == email).first()
                assert created_user is not None
                assert created_user.email_verified is True

            # Reuse must fail
            reuse = client.post("/v1/auth/verify-email", json={"email": email, "otp": valid_otp})
            assert reuse.status_code == 400

            # Login now succeeds using HttpOnly cookies (no raw JWT tokens exposed in JSON body)
            login_ok = client.post("/v1/auth/login", json={"email": email, "password": "StrongPassword123!"})
            assert login_ok.status_code == 200
            assert "access_token" not in login_ok.json()
            assert "refresh_token" not in login_ok.json()
            assert "lg_access_token" in client.cookies

            # 8. Password reset flow works independently for verified user
            login_rate_limiter.reset()
            forgot_ok = client.post("/v1/auth/forgot-password", json={"email": email})
            assert forgot_ok.status_code == 200
            reset_otp = sent_otps[-1][1]
            assert sent_otps[-1][2] == "password_reset"

            reset_ok = client.post(
                "/v1/auth/reset-password",
                json={"email": email, "otp": reset_otp, "new_password": "NewStrongPassword456!"},
            )
            assert reset_ok.status_code == 200

            # Old password rejected, new password succeeds
            login_rate_limiter.reset()
            assert client.post("/v1/auth/login", json={"email": email, "password": "StrongPassword123!"}).status_code == 401
            assert client.post("/v1/auth/login", json={"email": email, "password": "NewStrongPassword456!"}).status_code == 200
    finally:
        set_test_outbox_hook(None)
