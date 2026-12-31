import os

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_URL", "postgresql+psycopg://postgres:test@localhost:5432/llm_guard_test")
os.environ.setdefault("JWT_SECRET", "t" * 48)
os.environ.setdefault("EMAIL_PROVIDER", "none")

from fastapi import FastAPI
from fastapi.testclient import TestClient

from core import middleware as mw
from core.config import get_settings
from core.middleware import SecurityAndRequestMiddleware, SlidingWindowRateLimiter, resolve_client_ip


def test_resolve_client_ip_ignores_spoofed_header_from_untrusted_peer():
    assert resolve_client_ip("203.0.113.50", "1.1.1.1", ["127.0.0.1", "10.0.0.0/8"]) == "203.0.113.50"


def test_resolve_client_ip_takes_rightmost_untrusted_hop_behind_trusted_proxy():
    # Attacker forged 1.1.1.1 on the left; trusted proxy appended real client 203.0.113.10
    resolved = resolve_client_ip(
        peer_ip="10.0.0.5",
        forwarded_for="1.1.1.1, 203.0.113.10",
        trusted_entries=["10.0.0.0/8", "172.16.0.0/12"],
    )
    assert resolved == "203.0.113.10"


def test_resolve_client_ip_multi_hop_trusted_chain():
    resolved = resolve_client_ip(
        peer_ip="172.18.0.4",
        forwarded_for="9.9.9.9, 198.51.100.22, 10.1.2.3",
        trusted_entries=["10.0.0.0/8", "172.16.0.0/12"],
    )
    assert resolved == "198.51.100.22"


def test_resolve_client_ip_rejects_malformed_entries():
    assert resolve_client_ip("10.0.0.5", "not-an-ip, <script>, 198.51.100.9", ["10.0.0.0/8"]) == "198.51.100.9"
    assert resolve_client_ip("10.0.0.5", "garbage", ["10.0.0.0/8"]) == "10.0.0.5"


def test_spoofed_xff_cannot_bypass_rate_limit_and_distinct_visitors_isolated(monkeypatch):
    old_trusted = os.environ.get("TRUSTED_PROXY_IPS")
    try:
        os.environ["TRUSTED_PROXY_IPS"] = "127.0.0.1,10.0.0.0/8"
        get_settings.cache_clear()
        test_limiter = SlidingWindowRateLimiter(limit_per_minute=2)
        monkeypatch.setattr(mw, "rate_limiter", test_limiter)

        app = FastAPI()
        app.add_middleware(SecurityAndRequestMiddleware)

        @app.get("/ping")
        def ping():
            return {"ok": True}

        # Peer is trusted reverse proxy 10.0.0.5
        client = TestClient(app, client=("10.0.0.5", 50000))

        # Visitor A behind proxy tries changing left-most spoofed IP — still shares bucket for 203.0.113.10
        assert client.get("/ping", headers={"X-Forwarded-For": "1.1.1.1, 203.0.113.10"}).status_code == 200
        assert client.get("/ping", headers={"X-Forwarded-For": "2.2.2.2, 203.0.113.10"}).status_code == 200
        assert client.get("/ping", headers={"X-Forwarded-For": "3.3.3.3, 203.0.113.10"}).status_code == 429

        # Visitor B behind the same proxy gets an independent rate-limit bucket
        assert client.get("/ping", headers={"X-Forwarded-For": "198.51.100.77"}).status_code == 200

        # Untrusted peer cannot spoof X-Forwarded-For to bypass its own rate limit
        direct = TestClient(app, client=("198.51.100.99", 50001))
        assert direct.get("/ping", headers={"X-Forwarded-For": "4.4.4.4"}).status_code == 200
        assert direct.get("/ping", headers={"X-Forwarded-For": "5.5.5.5"}).status_code == 200
        assert direct.get("/ping", headers={"X-Forwarded-For": "6.6.6.6"}).status_code == 429
    finally:
        if old_trusted is None:
            os.environ.pop("TRUSTED_PROXY_IPS", None)
        else:
            os.environ["TRUSTED_PROXY_IPS"] = old_trusted
        get_settings.cache_clear()
