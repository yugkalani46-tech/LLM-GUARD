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


def test_health_ready_and_auth_lifecycle():
    with _setup_client() as client:
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 200

        unique_email = f"secops-{uuid.uuid4().hex[:8]}@example.org"
        # Register owner + workspace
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
        data = reg.json()
        access = data["access_token"]
        refresh = data["refresh_token"]

        # Refresh token rotation
        ref_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh})
        assert ref_resp.status_code == 200
        new_refresh = ref_resp.json()["refresh_token"]
        assert new_refresh != refresh

        # Reuse of old refresh token must fail
        reuse_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh})
        assert reuse_resp.status_code == 401

        # Re-login and test logout revocation
        login = client.post(
            "/v1/auth/login",
            json={"email": unique_email, "password": "StrongPassword123!"},
        )
        assert login.status_code == 200
        rt2 = login.json()["refresh_token"]
        assert client.post("/v1/auth/logout", json={"refresh_token": rt2}).status_code == 200
        assert client.post("/v1/auth/refresh", json={"refresh_token": rt2}).status_code == 401
        assert access
