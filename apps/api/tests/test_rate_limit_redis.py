"""Regression tests for Redis-backed distributed sliding-window rate limiting."""

import concurrent.futures
import math
import os
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from core import middleware
from core.middleware import RateLimitBackendUnavailable, RedisSlidingWindowRateLimiter


class _FakeRedisScript:
    """Thread-safe in-memory equivalent of _SLIDING_WINDOW_LUA for unit testing."""

    def __init__(self, store: "_FakeRedis") -> None:
        self._store = store

    def __call__(self, keys, args):
        if not self._store.available:
            raise ConnectionError("Redis connection lost")
        key = keys[0]
        now_ms = int(args[0])
        window_ms = int(args[1])
        limit = int(args[2])
        member = str(args[3])
        cutoff = now_ms - window_ms

        with self._store._lock:
            zset = self._store._data.setdefault(key, {})
            stale = [m for m, ts in zset.items() if ts <= cutoff]
            for m in stale:
                del zset[m]
            if len(zset) >= limit:
                oldest_ts = min(zset.values())
                remaining_ms = window_ms - (now_ms - oldest_ts)
                retry_after = max(1, math.ceil(remaining_ms / 1000))
                return [0, retry_after]
            zset[member] = now_ms
            return [1, 0]


class _FakeRedis:
    def __init__(self) -> None:
        self._data: dict[str, dict[str, int]] = {}
        self._lock = threading.Lock()
        self.available = True

    def register_script(self, script: str):
        assert "ZREMRANGEBYSCORE" in script
        assert "ZCARD" in script
        assert "ZADD" in script
        assert "PEXPIRE" in script
        return _FakeRedisScript(self)


def test_two_instances_share_rate_limit_state():
    shared_redis = _FakeRedis()
    instance_a = RedisSlidingWindowRateLimiter(shared_redis, limit_per_minute=4, key_prefix="lg:rl:test:")
    instance_b = RedisSlidingWindowRateLimiter(shared_redis, limit_per_minute=4, key_prefix="lg:rl:test:")

    assert instance_a.allow("ip:203.0.113.10")[0] is True
    assert instance_b.allow("ip:203.0.113.10")[0] is True
    assert instance_a.allow("ip:203.0.113.10")[0] is True
    assert instance_b.allow("ip:203.0.113.10")[0] is True

    allowed, retry_after = instance_a.allow("ip:203.0.113.10")
    assert allowed is False
    assert retry_after >= 1


def test_sliding_window_expiry():
    shared_redis = _FakeRedis()
    limiter = RedisSlidingWindowRateLimiter(
        shared_redis,
        limit_per_minute=2,
        key_prefix="lg:rl:exp:",
        window_seconds=0.2,
    )
    assert limiter.allow("ip:1.2.3.4")[0] is True
    assert limiter.allow("ip:1.2.3.4")[0] is True
    allowed, retry_after = limiter.allow("ip:1.2.3.4")
    assert allowed is False
    assert retry_after >= 1

    time.sleep(0.25)
    assert limiter.allow("ip:1.2.3.4")[0] is True


def test_concurrent_requests_respect_limit():
    shared_redis = _FakeRedis()
    limiter = RedisSlidingWindowRateLimiter(shared_redis, limit_per_minute=5, key_prefix="lg:rl:conc:")

    def _hit(_):
        return limiter.allow("ip:198.51.100.7")[0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(_hit, range(20)))

    assert results.count(True) == 5
    assert results.count(False) == 15


def test_redis_unavailability_fails_closed_and_recovers(monkeypatch):
    shared_redis = _FakeRedis()
    rl = RedisSlidingWindowRateLimiter(shared_redis, limit_per_minute=5, key_prefix="lg:rl:down:")
    monkeypatch.setattr(middleware, "rate_limiter", rl)

    shared_redis.available = False
    with pytest.raises(RateLimitBackendUnavailable):
        rl.allow("ip:198.51.100.8")

    from main import app

    client = TestClient(app)
    resp = client.get("/v1/engine/status")
    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "rate_limit_unavailable"
    assert resp.headers.get("Retry-After") == "5"

    # Recovery
    shared_redis.available = True
    resp_ok = client.get("/v1/engine/status")
    assert resp_ok.status_code == 200


@pytest.mark.skipif(not os.environ.get("REDIS_URL"), reason="Live REDIS_URL not configured in this environment")
def test_live_redis_multi_instance_sharing():
    import redis

    client = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)
    client.ping()
    prefix = f"lg:rl:live:{uuid.uuid4().hex[:8]}:"
    inst_a = RedisSlidingWindowRateLimiter(client, limit_per_minute=3, key_prefix=prefix)
    inst_b = RedisSlidingWindowRateLimiter(client, limit_per_minute=3, key_prefix=prefix)
    try:
        assert inst_a.allow("k1")[0] is True
        assert inst_b.allow("k1")[0] is True
        assert inst_a.allow("k1")[0] is True
        allowed, retry_after = inst_b.allow("k1")
        assert allowed is False
        assert retry_after >= 1
    finally:
        client.delete(f"{prefix}k1")
