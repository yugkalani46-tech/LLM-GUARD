import hashlib
import ipaddress
import re
import secrets
import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Deque, Dict, Iterable, Optional, Protocol, Union

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from core.config import get_settings
from core.logging import get_logger, request_id_ctx

logger = get_logger("llm_guard.http")

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def parse_trusted_proxy_networks(entries: Iterable[str]) -> list[IPNetwork]:
    """Parse exact IP addresses or CIDR ranges into ip_network objects."""
    networks: list[IPNetwork] = []
    for raw in entries:
        item = raw.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return networks


def _is_trusted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, networks: list[IPNetwork]) -> bool:
    return any(ip_obj in net for net in networks)


def resolve_client_ip(
    peer_ip: str,
    forwarded_for: str,
    trusted_entries: Iterable[str],
) -> str:
    """Resolve the real client IP without trusting client-spoofed left-most X-Forwarded-For entries.

    Walks the proxy chain ``[...valid_xff_ips, peer_ip]`` from right to left and returns the
    first valid IP that is NOT inside ``trusted_entries``. If ``peer_ip`` itself is untrusted,
    ``X-Forwarded-For`` is ignored completely.
    """
    raw_peer = (peer_ip or "").strip()
    if not raw_peer:
        return "unknown"
    networks = parse_trusted_proxy_networks(trusted_entries)
    if not networks:
        return raw_peer
    try:
        peer_addr = ipaddress.ip_address(raw_peer)
    except ValueError:
        return raw_peer
    if not _is_trusted_ip(peer_addr, networks):
        return str(peer_addr)
    if not forwarded_for:
        return str(peer_addr)

    valid_hops: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for part in forwarded_for.split(","):
        candidate = part.strip()
        if not candidate:
            continue
        try:
            valid_hops.append(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    if not valid_hops:
        return str(peer_addr)

    chain = [*valid_hops, peer_addr]
    for hop in reversed(chain):
        if not _is_trusted_ip(hop, networks):
            return str(hop)
    # Every valid hop is a trusted internal proxy; use the earliest valid hop
    return str(valid_hops[0])


class RateLimitBackendUnavailable(RuntimeError):
    """Raised when the configured distributed rate-limit backend cannot be reached."""


class RateLimiterProtocol(Protocol):
    limit: int

    def allow(self, key: str) -> tuple[bool, int]: ...

    def reset(self) -> None: ...


_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local window_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local nonce = ARGV[3]

local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local member = tostring(now_ms) .. ':' .. nonce
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local current = redis.call('ZCARD', key)
if current >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = 1
    if #oldest >= 2 then
        local oldest_ts = tonumber(oldest[2])
        local remaining_ms = window_ms - (now_ms - oldest_ts)
        retry_after = math.max(1, math.ceil(remaining_ms / 1000))
    end
    redis.call('PEXPIRE', key, window_ms)
    return {0, retry_after}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, 0}
"""

_AUTH_RATE_LIMIT_PATHS = {
    "/v1/auth/login",
    "/v1/auth/register",
    "/v1/auth/forgot-password",
    "/v1/auth/verify-email",
    "/v1/auth/resend-otp",
    "/v1/auth/reset-password",
    "/v1/auth/refresh",
}

_CSRF_EXEMPT_PATHS = {
    "/v1/auth/login",
    "/v1/auth/register",
    "/v1/auth/verify-email",
    "/v1/auth/resend-otp",
    "/v1/auth/forgot-password",
    "/v1/auth/reset-password",
}


class SlidingWindowRateLimiter:
    """In-memory per-client sliding-window rate limiter (60s window)."""

    def __init__(self, limit_per_minute: int = 120, max_keys: int = 10000) -> None:
        self.limit = limit_per_minute
        self.window_seconds = 60.0
        self.max_keys = max_keys
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if len(self._hits) >= self.max_keys and key not in self._hits:
                stale = [k for k, dq in self._hits.items() if not dq or dq[-1] < cutoff]
                for k in stale:
                    del self._hits[k]
                if len(self._hits) >= self.max_keys:
                    # Evict oldest key to bound memory
                    oldest_key = next(iter(self._hits))
                    del self._hits[oldest_key]
            q = self._hits[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.limit:
                retry_after = max(1, int(self.window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class RedisSlidingWindowRateLimiter:
    """Distributed atomic sliding-window rate limiter backed by Redis Lua scripting.

    Never falls back to an in-memory limiter: connection errors raise
    RateLimitBackendUnavailable so middleware fails closed with HTTP 503.
    """

    def __init__(
        self,
        redis_client: Any,
        limit_per_minute: int = 120,
        key_prefix: str = "lg:rl:",
        window_seconds: float = 60.0,
    ) -> None:
        self._client = redis_client
        self.limit = limit_per_minute
        self.window_seconds = window_seconds
        self.window_ms = int(window_seconds * 1000)
        self.key_prefix = key_prefix
        self._script = self._client.register_script(_SLIDING_WINDOW_LUA)

    def allow(self, key: str) -> tuple[bool, int]:
        nonce = uuid.uuid4().hex
        redis_key = f"{self.key_prefix}{key}"
        try:
            result = self._script(
                keys=[redis_key],
                args=[self.window_ms, self.limit, nonce],
            )
            allowed = bool(int(result[0]))
            retry_after = int(result[1])
            return allowed, retry_after
        except Exception as exc:
            logger.error("Redis rate limiter error: %s", type(exc).__name__)
            raise RateLimitBackendUnavailable("Distributed rate-limit backend is unavailable.") from exc

    def ping(self) -> bool:
        return bool(self._client.ping())

    def reset(self) -> None:
        """Delete only keys belonging to this limiter's prefix (for test isolation)."""
        keys = list(self._client.scan_iter(match=f"{self.key_prefix}*"))
        if keys:
            self._client.delete(*keys)


def create_redis_client(redis_url: str) -> Any:
    import redis

    return redis.Redis.from_url(
        redis_url,
        socket_connect_timeout=2.0,
        socket_timeout=2.0,
        decode_responses=True,
    )


def build_rate_limiters(
    *,
    redis_url: Optional[str] = None,
    redis_client: Optional[Any] = None,
    limit_per_minute: Optional[int] = None,
    login_limit_per_minute: Optional[int] = None,
) -> tuple[RateLimiterProtocol, RateLimiterProtocol]:
    settings = get_settings()
    rl_limit = limit_per_minute if limit_per_minute is not None else settings.RATE_LIMIT_PER_MINUTE
    login_limit = (
        login_limit_per_minute if login_limit_per_minute is not None else settings.LOGIN_RATE_LIMIT_PER_MINUTE
    )
    effective_url = redis_url if redis_url is not None else settings.REDIS_URL
    if redis_client is not None:
        return (
            RedisSlidingWindowRateLimiter(redis_client, limit_per_minute=rl_limit, key_prefix="lg:rl:api:"),
            RedisSlidingWindowRateLimiter(redis_client, limit_per_minute=login_limit, key_prefix="lg:rl:auth:"),
        )
    if effective_url:
        client = create_redis_client(effective_url)
        return (
            RedisSlidingWindowRateLimiter(client, limit_per_minute=rl_limit, key_prefix="lg:rl:api:"),
            RedisSlidingWindowRateLimiter(client, limit_per_minute=login_limit, key_prefix="lg:rl:auth:"),
        )
    if settings.APP_ENV == "production":
        raise RuntimeError(
            "In-memory rate limiting is forbidden in production. Configure REDIS_URL."
        )
    return (
        SlidingWindowRateLimiter(limit_per_minute=rl_limit),
        SlidingWindowRateLimiter(limit_per_minute=login_limit),
    )


rate_limiter, login_rate_limiter = build_rate_limiters()


def check_redis_health() -> tuple[bool, str]:
    """Return (ok, status_label) for the configured distributed Redis backend."""
    current_settings = get_settings()
    if not current_settings.REDIS_URL:
        if current_settings.APP_ENV == "production":
            return False, "unconfigured"
        return True, "skipped"
    if isinstance(rate_limiter, RedisSlidingWindowRateLimiter):
        try:
            return (True, "ok") if rate_limiter.ping() else (False, "error")
        except Exception as exc:
            logger.error("Redis readiness ping failed: %s", type(exc).__name__)
            return False, "error"
    return False, "error"


_ACCOUNT_LOGIN_LIMIT = 10
_ACCOUNT_LOGIN_WINDOW_SECONDS = 900.0  # 15-minute temporary sliding window (no permanent lockout)
_ACCOUNT_MAX_KEYS = 10000
_mem_failed_logins: Dict[str, Deque[tuple[float, str]]] = defaultdict(deque)
_mem_failed_lock = Lock()

# Atomic reserve-then-release Lua scripts using Redis server TIME so concurrent
# login attempts across multiple API replicas cannot bypass the per-account limit.
_ACCOUNT_RESERVE_LUA = """
local key = KEYS[1]
local window_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local nonce = ARGV[3]

local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local current = redis.call('ZCARD', key)
if current >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = 60
    if #oldest >= 2 then
        local oldest_ts = tonumber(oldest[2])
        local remaining_ms = window_ms - (now_ms - oldest_ts)
        retry_after = math.max(1, math.ceil(remaining_ms / 1000))
    end
    redis.call('PEXPIRE', key, window_ms)
    return {0, retry_after}
end
local member = 'r:' .. tostring(now_ms) .. ':' .. nonce
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, member}
"""

_ACCOUNT_PROMOTE_FAIL_LUA = """
local key = KEYS[1]
local member = ARGV[1]
local window_ms = tonumber(ARGV[2])
local score = redis.call('ZSCORE', key, member)
if score then
    redis.call('ZREM', key, member)
    local failed_member = 'f:' .. string.sub(member, 3)
    redis.call('ZADD', key, score, failed_member)
    redis.call('PEXPIRE', key, window_ms)
end
return 1
"""

_ACCOUNT_CLEAR_FAILURES_LUA = """
local key = KEYS[1]
local own_token = ARGV[1]
local members = redis.call('ZRANGE', key, 0, -1)
for _, m in ipairs(members) do
    if string.sub(m, 1, 2) == 'f:' or (own_token ~= '' and m == own_token) then
        redis.call('ZREM', key, m)
    end
end
if redis.call('ZCARD', key) == 0 then
    redis.call('DEL', key)
end
return 1
"""

_ACCOUNT_RELEASE_LUA = """
local key = KEYS[1]
local member = ARGV[1]
redis.call('ZREM', key, member)
if redis.call('ZCARD', key) == 0 then
    redis.call('DEL', key)
end
return 1
"""

_ACCOUNT_CHECK_LUA = """
local key = KEYS[1]
local window_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])

local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local current = redis.call('ZCARD', key)
if current >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = 60
    if #oldest >= 2 then
        local oldest_ts = tonumber(oldest[2])
        local remaining_ms = window_ms - (now_ms - oldest_ts)
        retry_after = math.max(1, math.ceil(remaining_ms / 1000))
    end
    redis.call('PEXPIRE', key, window_ms)
    return {0, retry_after}
end
return {1, 0}
"""

_account_scripts_lock = Lock()
_account_scripts_cache: tuple[Any, Any, Any, Any, Any, Any] | None = None


def _account_throttle_key(email: str) -> str:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return f"lg:acct_rl:{digest}"


def _redis_now_ms(rc: Any) -> int:
    """Use Redis server TIME so clock skew across API replicas never shifts the window."""
    sec, usec = rc.time()
    return (int(sec) * 1000) + (int(usec) // 1000)


def _prune_mem_failed_logins(now: float, key: str) -> None:
    cutoff_m = now - _ACCOUNT_LOGIN_WINDOW_SECONDS
    if len(_mem_failed_logins) >= _ACCOUNT_MAX_KEYS and key not in _mem_failed_logins:
        stale = [k for k, dq in _mem_failed_logins.items() if not dq or dq[-1][0] < cutoff_m]
        for k in stale:
            del _mem_failed_logins[k]
        if len(_mem_failed_logins) >= _ACCOUNT_MAX_KEYS:
            del _mem_failed_logins[next(iter(_mem_failed_logins))]


def _account_redis_client() -> Any:
    if isinstance(login_rate_limiter, RedisSlidingWindowRateLimiter):
        return login_rate_limiter._client
    return None


def _get_account_scripts(rc: Any) -> tuple[Any, Any, Any, Any, Any]:
    global _account_scripts_cache
    with _account_scripts_lock:
        if _account_scripts_cache is not None and _account_scripts_cache[0] is rc:
            return (
                _account_scripts_cache[1],
                _account_scripts_cache[2],
                _account_scripts_cache[3],
                _account_scripts_cache[4],
                _account_scripts_cache[5],
            )
        reserve_s = rc.register_script(_ACCOUNT_RESERVE_LUA)
        release_s = rc.register_script(_ACCOUNT_RELEASE_LUA)
        check_s = rc.register_script(_ACCOUNT_CHECK_LUA)
        promote_s = rc.register_script(_ACCOUNT_PROMOTE_FAIL_LUA)
        clear_s = rc.register_script(_ACCOUNT_CLEAR_FAILURES_LUA)
        _account_scripts_cache = (rc, reserve_s, release_s, check_s, promote_s, clear_s)
        return reserve_s, release_s, check_s, promote_s, clear_s


def reserve_account_login_attempt(email: str) -> str:
    """Atomically check AND reserve a login attempt slot in a single Redis Lua script.

    Prevents concurrent brute-force races across multiple API replicas.
    Call ``clear_failed_login_attempts(email)`` after successful sign-in, or
    ``release_account_login_attempt(email, token)`` when the password matched
    but login is blocked by account state (inactive/unverified).
    """
    rkey = _account_throttle_key(email)
    nonce = uuid.uuid4().hex
    window_ms = int(_ACCOUNT_LOGIN_WINDOW_SECONDS * 1000)
    rc = _account_redis_client()
    if rc is not None:
        try:
            reserve_s, _, _, _, _ = _get_account_scripts(rc)
            result = reserve_s(keys=[rkey], args=[window_ms, _ACCOUNT_LOGIN_LIMIT, nonce])
            allowed = bool(int(result[0]))
            if not allowed:
                retry_after = int(result[1])
                raise RateLimitBackendUnavailable(f"THROTTLED:{retry_after}")
            return str(result[1])
        except RateLimitBackendUnavailable:
            raise
        except Exception as exc:
            logger.error("Account login throttle reserve failed: %s", type(exc).__name__)
            raise RateLimitBackendUnavailable("Account throttle backend unavailable.") from exc

    now = time.monotonic()
    cutoff_m = now - _ACCOUNT_LOGIN_WINDOW_SECONDS
    with _mem_failed_lock:
        _prune_mem_failed_logins(now, rkey)
        q = _mem_failed_logins[rkey]
        while q and q[0][0] < cutoff_m:
            q.popleft()
        if len(q) >= _ACCOUNT_LOGIN_LIMIT:
            retry_after = max(1, int(_ACCOUNT_LOGIN_WINDOW_SECONDS - (now - q[0][0])))
            raise RateLimitBackendUnavailable(f"THROTTLED:{retry_after}")
        member = f"r:{int(now * 1000)}:{nonce}"
        q.append((now, member))
        return member


def confirm_failed_login_attempt(email: str, token: str) -> None:
    """Promote an in-flight login reservation to a completed failure entry."""
    if not token:
        return
    rkey = _account_throttle_key(email)
    window_ms = int(_ACCOUNT_LOGIN_WINDOW_SECONDS * 1000)
    rc = _account_redis_client()
    if rc is not None:
        try:
            _, _, _, promote_s, _ = _get_account_scripts(rc)
            promote_s(keys=[rkey], args=[token, window_ms])
            return
        except Exception as exc:
            logger.error("Account login failure promote error: %s", type(exc).__name__)
            return
    with _mem_failed_lock:
        q = _mem_failed_logins.get(rkey)
        if not q:
            return
        _mem_failed_logins[rkey] = deque(
            (ts, f"f:{m[2:]}" if m == token and m.startswith("r:") else m)
            for ts, m in q
        )


def release_account_login_attempt(email: str, token: str) -> None:
    """Release a single previously reserved login attempt slot (e.g. non-password rejection or DB error)."""
    if not token:
        return
    rkey = _account_throttle_key(email)
    rc = _account_redis_client()
    if rc is not None:
        try:
            _, release_s, _, _, _ = _get_account_scripts(rc)
            release_s(keys=[rkey], args=[token])
            return
        except Exception as exc:
            logger.error("Account login throttle release error: %s", type(exc).__name__)
            return
    with _mem_failed_lock:
        q = _mem_failed_logins.get(rkey)
        if not q:
            return
        kept = deque(item for item in q if item[1] != token)
        if kept:
            _mem_failed_logins[rkey] = kept
        else:
            _mem_failed_logins.pop(rkey, None)


def assert_account_login_allowed(email: str) -> None:
    """Atomically verify whether an account is currently within its temporary throttle limit."""
    rkey = _account_throttle_key(email)
    window_ms = int(_ACCOUNT_LOGIN_WINDOW_SECONDS * 1000)
    rc = _account_redis_client()
    if rc is not None:
        try:
            _, _, check_s, _, _ = _get_account_scripts(rc)
            result = check_s(keys=[rkey], args=[window_ms, _ACCOUNT_LOGIN_LIMIT])
            if not bool(int(result[0])):
                raise RateLimitBackendUnavailable(f"THROTTLED:{int(result[1])}")
            return
        except RateLimitBackendUnavailable:
            raise
        except Exception as exc:
            logger.error("Account login throttle check failed: %s", type(exc).__name__)
            raise RateLimitBackendUnavailable("Account throttle backend unavailable.") from exc

    now = time.monotonic()
    cutoff_m = now - _ACCOUNT_LOGIN_WINDOW_SECONDS
    with _mem_failed_lock:
        if rkey not in _mem_failed_logins:
            return
        q = _mem_failed_logins[rkey]
        while q and q[0][0] < cutoff_m:
            q.popleft()
        if not q:
            _mem_failed_logins.pop(rkey, None)
            return
        if len(q) >= _ACCOUNT_LOGIN_LIMIT:
            retry_after = max(1, int(_ACCOUNT_LOGIN_WINDOW_SECONDS - (now - q[0][0])))
            raise RateLimitBackendUnavailable(f"THROTTLED:{retry_after}")


def record_failed_login_attempt(email: str) -> None:
    """Record a failed login attempt for account-keyed temporary throttling (never stores raw email)."""
    rkey = _account_throttle_key(email)
    window_ms = int(_ACCOUNT_LOGIN_WINDOW_SECONDS * 1000)
    rc = _account_redis_client()
    if rc is not None:
        try:
            reserve_s, _, _, promote_s, _ = _get_account_scripts(rc)
            res = reserve_s(keys=[rkey], args=[window_ms, _ACCOUNT_LOGIN_LIMIT, uuid.uuid4().hex])
            if bool(int(res[0])):
                promote_s(keys=[rkey], args=[str(res[1]), window_ms])
            return
        except Exception as exc:
            logger.error("Account login failure record error: %s", type(exc).__name__)
            return
    now = time.monotonic()
    cutoff_m = now - _ACCOUNT_LOGIN_WINDOW_SECONDS
    with _mem_failed_lock:
        _prune_mem_failed_logins(now, rkey)
        q = _mem_failed_logins[rkey]
        while q and q[0][0] < cutoff_m:
            q.popleft()
        q.append((now, f"f:{int(now * 1000)}:{uuid.uuid4().hex}"))


def clear_failed_login_attempts(email: str, own_token: Optional[str] = None) -> None:
    """Clear completed failure entries after a successful login.

    When ``own_token`` is provided, removes ONLY completed failures (``f:*``) and
    the caller's own reservation so other concurrent in-flight password checks
    retain their reserved slots. When ``own_token`` is ``None`` (test resets),
    removes the entire account throttle key.
    """
    rkey = _account_throttle_key(email)
    rc = _account_redis_client()
    if rc is not None:
        try:
            if own_token is None:
                rc.delete(rkey)
            else:
                _, _, _, _, clear_s = _get_account_scripts(rc)
                clear_s(keys=[rkey], args=[own_token])
            return
        except Exception as exc:
            logger.error("Account login throttle clear error: %s", type(exc).__name__)
            return
    with _mem_failed_lock:
        if own_token is None:
            _mem_failed_logins.pop(rkey, None)
            return
        q = _mem_failed_logins.get(rkey)
        if not q:
            return
        kept = deque(
            item for item in q if not item[1].startswith("f:") and item[1] != own_token
        )
        if kept:
            _mem_failed_logins[rkey] = kept
        else:
            _mem_failed_logins.pop(rkey, None)


def _payload_too_large_response(max_bytes: int, rid: str) -> JSONResponse:
    return JSONResponse(
        status_code=413,
        content={
            "error": {
                "code": "payload_too_large",
                "message": f"Request exceeds maximum size of {max_bytes} bytes.",
                "details": None,
            },
            "request_id": rid,
        },
        headers={"X-Request-ID": rid},
    )


_TRACE_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._:-]")


def _sanitize_trace_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = _TRACE_ID_SAFE_RE.sub("", raw.strip())[:128]
    return cleaned or None


class SecurityAndRequestMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        # Always generate a server-controlled request_id for event persistence & analytics counting
        rid = str(uuid.uuid4())
        client_trace_id = _sanitize_trace_id(request.headers.get("X-Request-ID"))
        token = request_id_ctx.set(rid)
        settings = get_settings()
        start = time.perf_counter()
        norm_path = request.url.path.rstrip("/") or "/"

        try:
            # 1. Request size cap check (handles Content-Length AND chunked Transfer-Encoding)
            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    cl_val = int(content_length)
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": {
                                "code": "invalid_content_length",
                                "message": "Invalid Content-Length header.",
                                "details": None,
                            },
                            "request_id": rid,
                        },
                        headers={"X-Request-ID": rid},
                    )
                if cl_val < 0:
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": {
                                "code": "invalid_content_length",
                                "message": "Negative Content-Length header is not allowed.",
                                "details": None,
                            },
                            "request_id": rid,
                        },
                        headers={"X-Request-ID": rid},
                    )
                if cl_val > settings.MAX_REQUEST_BYTES:
                    return _payload_too_large_response(settings.MAX_REQUEST_BYTES, rid)
            elif request.method in ("POST", "PUT", "PATCH"):
                # Bounded read for chunked requests without Content-Length
                collected = bytearray()
                async for chunk in request.stream():
                    collected.extend(chunk)
                    if len(collected) > settings.MAX_REQUEST_BYTES:
                        return _payload_too_large_response(settings.MAX_REQUEST_BYTES, rid)
                # Cache validated body on Request so downstream handlers can read it
                request._body = bytes(collected)  # type: ignore[attr-defined]

            # 2. Rate limiting (never rate-limit CORS preflight OPTIONS, /health, or /ready)
            if request.method != "OPTIONS" and norm_path not in ("/health", "/v1/health", "/ready", "/v1/ready"):
                peer_ip = request.client.host if request.client else "unknown"
                forwarded_for = request.headers.get("x-forwarded-for", "")
                client_ip = resolve_client_ip(peer_ip, forwarded_for, settings.trusted_proxy_list)
                try:
                    if norm_path in _AUTH_RATE_LIMIT_PATHS:
                        allowed, retry_after = login_rate_limiter.allow(f"auth:{client_ip}")
                    else:
                        # Rate-limit by client IP (cannot be bypassed by spoofing random X-API-Key headers)
                        allowed, retry_after = rate_limiter.allow(f"ip:{client_ip}")
                        api_key_hdr = request.headers.get("x-api-key", "").strip()
                        if allowed and api_key_hdr.startswith("lg_live_"):
                            key_digest = hashlib.sha256(api_key_hdr.encode("utf-8")).hexdigest()[:16]
                            allowed, retry_after = rate_limiter.allow(f"key:{key_digest}")
                except RateLimitBackendUnavailable:
                    return JSONResponse(
                        status_code=503,
                        content={
                            "error": {
                                "code": "rate_limit_unavailable",
                                "message": "Service temporarily unavailable. Please retry shortly.",
                                "details": None,
                            },
                            "request_id": rid,
                        },
                        headers={
                            "X-Request-ID": rid,
                            "Retry-After": "5",
                        },
                    )
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        content={
                            "error": {
                                "code": "rate_limit_exceeded",
                                "message": "Rate limit exceeded. Please retry later.",
                                "details": {"retry_after_seconds": retry_after},
                            },
                            "request_id": rid,
                        },
                        headers={
                            "X-Request-ID": rid,
                            "Retry-After": str(retry_after),
                        },
                    )

            # 2.5 Double-submit CSRF protection for cookie-authenticated mutations
            if request.method in ("POST", "PUT", "PATCH", "DELETE"):
                has_auth_cookie = bool(
                    request.cookies.get("lg_access_token") or request.cookies.get("lg_refresh_token")
                )
                uses_explicit_header = bool(
                    request.headers.get("x-api-key") or request.headers.get("authorization")
                )
                if has_auth_cookie and not uses_explicit_header and norm_path not in _CSRF_EXEMPT_PATHS:
                    csrf_cookie = request.cookies.get("lg_csrf_token", "")
                    csrf_header = request.headers.get("x-csrf-token", "")
                    if not csrf_cookie or not csrf_header or not secrets.compare_digest(csrf_cookie, csrf_header):
                        return JSONResponse(
                            status_code=403,
                            content={
                                "error": {
                                    "code": "csrf_validation_failed",
                                    "message": "Missing or invalid CSRF token.",
                                    "details": None,
                                },
                                "request_id": rid,
                            },
                            headers={"X-Request-ID": rid},
                        )

            response = await call_next(request)
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

            # Security headers
            response.headers["X-Request-ID"] = rid
            if client_trace_id:
                response.headers["X-Client-Request-ID"] = client_trace_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Cache-Control"] = "no-store"
            response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
            response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
            response.headers["Cross-Origin-Resource-Policy"] = "same-site"
            if norm_path not in ("/docs", "/redoc", "/openapi.json"):
                response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
            if settings.APP_ENV == "production":
                response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

            logger.info(
                "%s %s -> %s (%.2fms)",
                request.method,
                request.url.path,
                response.status_code,
                elapsed_ms,
            )
            return response
        finally:
            request_id_ctx.reset(token)
