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

        ref_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh})
        assert ref_resp.status_code == 200
        new_refresh = ref_resp.json()["refresh_token"]
        assert new_refresh != refresh

        # Reuse of old refresh token must fail
        reuse_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh})
        assert reuse_resp.status_code == 401

        assert client.post("/v1/auth/logout", json={"refresh_token": new_refresh}).status_code == 200
        assert client.post("/v1/auth/refresh", json={"refresh_token": new_refresh}).status_code == 401

    get_settings.cache_clear()
