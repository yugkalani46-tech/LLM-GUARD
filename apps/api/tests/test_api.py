import os
import uuid
import pytest

_LIVE_PG = os.environ.get("LIVE_PG_TEST") == "1"
pytestmark = pytest.mark.skipif(
    not _LIVE_PG,
    reason="Set LIVE_PG_TEST=1 with live PostgreSQL DATABASE_URL to run DB integration tests.",
)


def _setup_client():
    from fastapi.testclient import TestClient
    from core.database import Base, engine
    from main import app

    Base.metadata.create_all(bind=engine)
    return TestClient(app)


def test_health_ready_and_auth_lifecycle(monkeypatch):
    from core.config import get_settings

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_PROVIDER", "none")
    monkeypatch.setenv("ENABLE_DEV_OTP", "true")
    monkeypatch.setenv("DEV_OTP_CODE", "123456")
    get_settings.cache_clear()

    with _setup_client() as client:
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 200

        unique_email = f"secops-{uuid.uuid4().hex[:8]}@example.org"
        reg = client.post(
            "/v1/auth/register",
            json={
                "email": unique_email,
                "name": "SecOps Owner",
                "password": "StrongPassword123!",
                "workspace_name": "SecOps Prod",
            },
        )
        assert reg.status_code == 201
        assert reg.json()["requires_verification"] is True

        # Verify OTP in dev mode
        ver = client.post(
            "/v1/auth/verify-email",
            json={"email": unique_email, "otp": "123456"},
        )
        assert ver.status_code == 200

        # Login and test refresh rotation + revocation
        login = client.post(
            "/v1/auth/login",
            json={"email": unique_email, "password": "StrongPassword123!"},
        )
        assert login.status_code == 200
        refresh = login.json()["refresh_token"]
        csrf_hdr = {"X-CSRF-Token": client.cookies.get("lg_csrf_token", "")}

        ref_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh}, headers=csrf_hdr)
        assert ref_resp.status_code == 200
        new_refresh = ref_resp.json()["refresh_token"]
        assert new_refresh != refresh

        # Reuse of old refresh token must fail
        csrf_hdr = {"X-CSRF-Token": client.cookies.get("lg_csrf_token", "")}
        reuse_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh}, headers=csrf_hdr)
        assert reuse_resp.status_code == 401

        assert client.post("/v1/auth/logout", json={"refresh_token": new_refresh}, headers=csrf_hdr).status_code == 200
        assert client.post("/v1/auth/refresh", json={"refresh_token": new_refresh}).status_code == 401

    get_settings.cache_clear()


def test_httponly_cookie_auth_and_csrf_protection(monkeypatch):
    from core.config import get_settings

    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("EMAIL_PROVIDER", "none")
    monkeypatch.setenv("ENABLE_DEV_OTP", "true")
    monkeypatch.setenv("DEV_OTP_CODE", "123456")
    get_settings.cache_clear()

    with _setup_client() as client:
        email = f"cookie-{uuid.uuid4().hex[:8]}@example.org"
        reg = client.post(
            "/v1/auth/register",
            json={"email": email, "name": "Cookie Tester", "password": "StrongPassword123!"},
        )
        assert reg.status_code == 201
        assert client.post("/v1/auth/verify-email", json={"email": email, "otp": "123456"}).status_code == 200

        login = client.post("/v1/auth/login", json={"email": email, "password": "StrongPassword123!"})
        assert login.status_code == 200
        assert "lg_access_token" in client.cookies
        assert "lg_csrf_token" in client.cookies

        # Cookie-authenticated GET works without CSRF header
        assert client.get("/v1/auth/me").status_code == 200

        # Cookie-authenticated POST without X-CSRF-Token is blocked with 403
        no_csrf = client.post("/v1/playground/analyze", json={"text": "Hello"})
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "csrf_validation_failed"

        # Cookie-authenticated POST with matching X-CSRF-Token succeeds
        csrf_val = client.cookies.get("lg_csrf_token")
        with_csrf = client.post(
            "/v1/playground/analyze",
            json={"text": "Hello"},
            headers={"X-CSRF-Token": csrf_val},
        )
        assert with_csrf.status_code == 200

        # Cookie-based logout clears cookies and revokes refresh token
        out = client.post("/v1/auth/logout", json={}, headers={"X-CSRF-Token": csrf_val})
        assert out.status_code == 200
        assert client.get("/v1/auth/me").status_code == 401

    get_settings.cache_clear()
