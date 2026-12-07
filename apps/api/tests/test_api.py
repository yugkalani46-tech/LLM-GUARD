import os
import tempfile
from pathlib import Path
import uuid

_tmp_db = Path(tempfile.gettempdir()) / "llm_guard_pytest_builtin.db"
if _tmp_db.exists():
    _tmp_db.unlink()
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp_db.as_posix()}"
os.environ["APP_ENV"] = "test"

from fastapi.testclient import TestClient  # noqa: E402
from core.database import Base, engine  # noqa: E402
from main import app  # noqa: E402


def _setup_client():
    Base.metadata.create_all(bind=engine)
    return TestClient(app)


def test_health_ready_and_password_only_auth_lifecycle():
    with _setup_client() as client:
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 200

        email = f"user-{uuid.uuid4().hex[:8]}@example.org"
        # 1. Password-only signup immediately activates user and sets HttpOnly cookies
        reg = client.post(
            "/v1/auth/register",
            json={
                "email": email,
                "name": "Test User",
                "password": "StrongPassword123!",
                "workspace_name": "Built-in SQLite WS",
            },
        )
        assert reg.status_code == 201, reg.text
        assert "access_token" in reg.json()
        assert "lg_access_token" in client.cookies

        # 2. Direct login with email + password works immediately (no OTP)
        login = client.post(
            "/v1/auth/login",
            json={"email": email, "password": "StrongPassword123!"},
        )
        assert login.status_code == 200
        refresh = login.json()["refresh_token"]
        csrf_hdr = {"X-CSRF-Token": client.cookies.get("lg_csrf_token", "")}

        # 3. Refresh token rotation & reuse detection
        ref_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh}, headers=csrf_hdr)
        assert ref_resp.status_code == 200
        new_refresh = ref_resp.json()["refresh_token"]
        assert new_refresh != refresh

        csrf_hdr = {"X-CSRF-Token": client.cookies.get("lg_csrf_token", "")}
        reuse_resp = client.post("/v1/auth/refresh", json={"refresh_token": refresh}, headers=csrf_hdr)
        assert reuse_resp.status_code == 401

        assert client.post("/v1/auth/logout", json={}, headers=csrf_hdr).status_code == 200
        assert client.get("/v1/auth/me").status_code == 401


def test_httponly_cookie_auth_and_csrf_protection():
    with _setup_client() as client:
        email = f"cookie-{uuid.uuid4().hex[:8]}@example.org"
        reg = client.post(
            "/v1/auth/register",
            json={"email": email, "name": "Cookie Tester", "password": "StrongPassword123!"},
        )
        assert reg.status_code == 201
        assert "lg_access_token" in client.cookies
        assert "lg_csrf_token" in client.cookies

        assert client.get("/v1/auth/me").status_code == 200

        no_csrf = client.post("/v1/playground/analyze", json={"text": "Hello"})
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "csrf_validation_failed"

        csrf_val = client.cookies.get("lg_csrf_token")
        with_csrf = client.post(
            "/v1/playground/analyze",
            json={"text": "Hello"},
            headers={"X-CSRF-Token": csrf_val},
        )
        assert with_csrf.status_code == 200
