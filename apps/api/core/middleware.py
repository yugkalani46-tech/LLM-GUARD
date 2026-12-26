import hashlib
import secrets
import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from core.config import get_settings
from core.logging import get_logger, request_id_ctx

logger = get_logger("llm_guard.http")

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


rate_limiter = SlidingWindowRateLimiter(limit_per_minute=get_settings().RATE_LIMIT_PER_MINUTE)
login_rate_limiter = SlidingWindowRateLimiter(limit_per_minute=get_settings().LOGIN_RATE_LIMIT_PER_MINUTE)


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


class SecurityAndRequestMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        # Always generate a server-controlled request_id for event persistence & analytics counting
        rid = str(uuid.uuid4())
        client_trace_id = request.headers.get("X-Request-ID")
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
                client_ip = request.client.host if request.client else "unknown"
                if norm_path in _AUTH_RATE_LIMIT_PATHS:
                    allowed, retry_after = login_rate_limiter.allow(f"auth:{client_ip}")
                else:
                    # Rate-limit by client IP (cannot be bypassed by spoofing random X-API-Key headers)
                    allowed, retry_after = rate_limiter.allow(f"ip:{client_ip}")
                    api_key_hdr = request.headers.get("x-api-key", "").strip()
                    if allowed and api_key_hdr.startswith("lg_live_"):
                        key_digest = hashlib.sha256(api_key_hdr.encode("utf-8")).hexdigest()[:16]
                        allowed, retry_after = rate_limiter.allow(f"key:{key_digest}")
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
