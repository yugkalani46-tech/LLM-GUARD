"""Pending signup store so accounts are created ONLY after successful OTP verification.

Backed by Redis (atomic Lua verification + single-use consumption) when REDIS_URL is
configured. Falls back to a bounded, thread-safe in-memory store strictly in
non-production environments when REDIS_URL is empty. Never stores plaintext passwords
or plaintext OTP codes (Argon2id password hash + HMAC-SHA256 OTP hash only).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Optional

from core.config import get_settings
from core.errors import AppError
from core.logging import get_logger
from core.security import generate_otp_code, hash_password

logger = get_logger("llm_guard.pending_reg")

_KEY_PREFIX = "lg:pending_reg:"
_MAX_IN_MEMORY_ENTRIES = 2000

_VERIFY_CONSUME_LUA = """
local key = KEYS[1]
local expected_hash = ARGV[1]
local now_ts = tonumber(ARGV[2])

local raw = redis.call('GET', key)
if not raw then
    return {'not_found', ''}
end

local data = cjson.decode(raw)
if tonumber(data['expires_at']) < now_ts then
    redis.call('DEL', key)
    return {'expired', ''}
end

local attempts = tonumber(data['attempts']) or 0
local max_attempts = tonumber(data['max_attempts']) or 5
if attempts >= max_attempts then
    redis.call('DEL', key)
    return {'max_attempts', ''}
end

if data['otp_hash'] ~= expected_hash then
    attempts = attempts + 1
    data['attempts'] = attempts
    if attempts >= max_attempts then
        redis.call('DEL', key)
        return {'max_attempts', ''}
    end
    local ttl = redis.call('TTL', key)
    if ttl < 1 then ttl = 60 end
    redis.call('SETEX', key, ttl, cjson.encode(data))
    return {'mismatch', tostring(attempts)}
end

redis.call('DEL', key)
return {'ok', raw}
"""

_mem_lock = threading.Lock()
_mem_store: dict[str, dict[str, Any]] = {}
_redis_client: Any = None
_redis_lock = threading.Lock()


@dataclass
class PendingRegistration:
    row_id: str
    email: str
    name: str
    workspace_name: str
    password_hash: str


def _email_key(email: str) -> str:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return f"{_KEY_PREFIX}{digest}"


def _hash_pending_otp(row_id: str, email: str, otp: str) -> str:
    settings = get_settings()
    msg = f"pending:{row_id}:{email.strip().lower()}:email_verify:{otp.strip()}".encode("utf-8")
    return hmac.new(settings.JWT_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _get_redis_if_configured() -> Any:
    global _redis_client
    settings = get_settings()
    if not settings.REDIS_URL:
        if settings.APP_ENV == "production":
            raise AppError(503, "registration_unavailable", "Registration is temporarily unavailable.")
        return None
    if _redis_client is not None:
        return _redis_client
    with _redis_lock:
        if _redis_client is None:
            import redis

            _redis_client = redis.Redis.from_url(
                settings.REDIS_URL,
                socket_connect_timeout=2.0,
                socket_timeout=2.0,
                decode_responses=True,
            )
    return _redis_client


def _save_raw(key: str, data: dict[str, Any], ttl_seconds: int) -> None:
    rc = _get_redis_if_configured()
    if rc is not None:
        try:
            rc.setex(key, max(60, ttl_seconds), json.dumps(data))
            return
        except Exception as exc:
            logger.error("Pending registration Redis write failed: %s", type(exc).__name__)
            raise AppError(503, "registration_unavailable", "Registration is temporarily unavailable.") from exc
    with _mem_lock:
        if len(_mem_store) >= _MAX_IN_MEMORY_ENTRIES and key not in _mem_store:
            now = time.time()
            expired = [k for k, v in _mem_store.items() if float(v.get("expires_at", 0)) < now]
            for k in expired:
                _mem_store.pop(k, None)
            if len(_mem_store) >= _MAX_IN_MEMORY_ENTRIES:
                _mem_store.pop(next(iter(_mem_store)), None)
        _mem_store[key] = dict(data)


def _load_raw(key: str) -> Optional[dict[str, Any]]:
    rc = _get_redis_if_configured()
    if rc is not None:
        try:
            raw = rc.get(key)
            return json.loads(raw) if raw else None
        except Exception as exc:
            logger.error("Pending registration Redis read failed: %s", type(exc).__name__)
            raise AppError(503, "registration_unavailable", "Registration is temporarily unavailable.") from exc
    with _mem_lock:
        item = _mem_store.get(key)
        return dict(item) if item else None


def delete_pending_registration(email: str) -> None:
    key = _email_key(email)
    rc = _get_redis_if_configured()
    if rc is not None:
        try:
            rc.delete(key)
            return
        except Exception as exc:
            logger.error("Pending registration Redis delete failed: %s", type(exc).__name__)
            return
    with _mem_lock:
        _mem_store.pop(key, None)


def restore_pending_registration(email: str, snapshot: Optional[dict[str, Any]]) -> None:
    if snapshot is None:
        delete_pending_registration(email)
        return
    settings = get_settings()
    ttl = settings.OTP_EXPIRY_SECONDS + settings.OTP_RESEND_COOLDOWN_SECONDS + 300
    _save_raw(_email_key(email), snapshot, ttl)


def has_pending_registration(email: str) -> bool:
    return _load_raw(_email_key(email)) is not None


def get_pending_registration_snapshot(email: str) -> Optional[dict[str, Any]]:
    return _load_raw(_email_key(email))


def create_pending_registration(
    *,
    email: str,
    name: str,
    password: str,
    workspace_name: Optional[str],
) -> tuple[str, Optional[dict[str, Any]]]:
    """Create or refresh a pending registration (Argon2id + HMAC-SHA256 OTP).

    Returns (plaintext_otp_for_delivery_only, previous_snapshot_for_rollback).
    """
    settings = get_settings()
    norm_email = email.strip().lower()
    key = _email_key(norm_email)
    now = time.time()

    previous = _load_raw(key)
    if previous:
        elapsed = now - float(previous.get("created_at", 0))
        if elapsed < settings.OTP_RESEND_COOLDOWN_SECONDS:
            wait_sec = max(1, int(settings.OTP_RESEND_COOLDOWN_SECONDS - elapsed))
            raise AppError(
                429,
                "otp_cooldown",
                f"Please wait {wait_sec} seconds before requesting a new verification code.",
                details={"retry_after_seconds": wait_sec},
            )

    row_id = str(uuid.uuid4())
    otp = generate_otp_code()
    ws_name = (workspace_name or "").strip() or f"{name.strip().split()[0]}'s Workspace"
    data = {
        "row_id": row_id,
        "email": norm_email,
        "name": name.strip(),
        "workspace_name": ws_name,
        "password_hash": hash_password(password),
        "otp_hash": _hash_pending_otp(row_id, norm_email, otp),
        "attempts": 0,
        "max_attempts": settings.OTP_MAX_ATTEMPTS,
        "created_at": now,
        "expires_at": now + settings.OTP_EXPIRY_SECONDS,
    }
    ttl = settings.OTP_EXPIRY_SECONDS + settings.OTP_RESEND_COOLDOWN_SECONDS + 300
    _save_raw(key, data, ttl)
    return otp, previous


def rotate_pending_registration_otp(email: str) -> Optional[tuple[str, dict[str, Any]]]:
    """Issue a new OTP for an existing pending registration, enforcing resend cooldown."""
    settings = get_settings()
    norm_email = email.strip().lower()
    key = _email_key(norm_email)
    previous = _load_raw(key)
    if not previous:
        return None

    now = time.time()
    elapsed = now - float(previous.get("created_at", 0))
    if elapsed < settings.OTP_RESEND_COOLDOWN_SECONDS:
        wait_sec = max(1, int(settings.OTP_RESEND_COOLDOWN_SECONDS - elapsed))
        raise AppError(
            429,
            "otp_cooldown",
            f"Please wait {wait_sec} seconds before requesting a new verification code.",
            details={"retry_after_seconds": wait_sec},
        )

    updated = dict(previous)
    row_id = str(uuid.uuid4())
    otp = generate_otp_code()
    updated["row_id"] = row_id
    updated["otp_hash"] = _hash_pending_otp(row_id, norm_email, otp)
    updated["attempts"] = 0
    updated["max_attempts"] = settings.OTP_MAX_ATTEMPTS
    updated["created_at"] = now
    updated["expires_at"] = now + settings.OTP_EXPIRY_SECONDS
    ttl = settings.OTP_EXPIRY_SECONDS + settings.OTP_RESEND_COOLDOWN_SECONDS + 300
    _save_raw(key, updated, ttl)
    return otp, previous


def _test_mutate_pending_registration(email: str, updates: dict[str, Any]) -> bool:
    """Test helper to shift created_at / expires_at without waiting real wall time."""
    settings = get_settings()
    key = _email_key(email)
    data = _load_raw(key)
    if not data:
        return False
    data.update(updates)
    ttl = settings.OTP_EXPIRY_SECONDS + settings.OTP_RESEND_COOLDOWN_SECONDS + 300
    _save_raw(key, data, ttl)
    return True


def verify_and_consume_pending_registration(email: str, otp_input: str) -> Optional[PendingRegistration]:
    """Atomically verify OTP against pending registration and consume on success.

    Returns None only if no pending registration exists for this email.
    Raises AppError on expired, locked-out, or mismatched OTP.
    """
    norm_email = email.strip().lower()
    key = _email_key(norm_email)
    existing = _load_raw(key)
    if not existing:
        return None

    row_id = str(existing["row_id"])
    expected_hash = _hash_pending_otp(row_id, norm_email, otp_input)
    now = time.time()

    rc = _get_redis_if_configured()
    if rc is not None:
        try:
            script = rc.register_script(_VERIFY_CONSUME_LUA)
            status, payload = script(keys=[key], args=[expected_hash, now])
        except Exception as exc:
            logger.error("Pending registration Redis verify failed: %s", type(exc).__name__)
            raise AppError(503, "registration_unavailable", "Verification is temporarily unavailable.") from exc

        if status == "not_found":
            return None
        if status == "expired":
            raise AppError(400, "expired_otp", "Verification code has expired. Please request a new one.")
        if status == "max_attempts":
            raise AppError(429, "otp_max_attempts", "Maximum verification attempts exceeded. Please sign up again.")
        if status == "mismatch":
            raise AppError(400, "invalid_otp", "Invalid or expired verification code.")
        data = json.loads(payload)
        return PendingRegistration(
            row_id=data["row_id"],
            email=data["email"],
            name=data["name"],
            workspace_name=data["workspace_name"],
            password_hash=data["password_hash"],
        )

    with _mem_lock:
        data = _mem_store.get(key)
        if not data:
            return None
        if float(data["expires_at"]) < now:
            _mem_store.pop(key, None)
            raise AppError(400, "expired_otp", "Verification code has expired. Please request a new one.")
        attempts = int(data.get("attempts", 0))
        max_attempts = int(data.get("max_attempts", 5))
        if attempts >= max_attempts:
            _mem_store.pop(key, None)
            raise AppError(429, "otp_max_attempts", "Maximum verification attempts exceeded. Please sign up again.")
        if not hmac.compare_digest(str(data["otp_hash"]), expected_hash):
            attempts += 1
            data["attempts"] = attempts
            if attempts >= max_attempts:
                _mem_store.pop(key, None)
                raise AppError(429, "otp_max_attempts", "Maximum verification attempts exceeded. Please sign up again.")
            raise AppError(400, "invalid_otp", "Invalid or expired verification code.")
        consumed = _mem_store.pop(key)
        return PendingRegistration(
            row_id=consumed["row_id"],
            email=consumed["email"],
            name=consumed["name"],
            workspace_name=consumed["workspace_name"],
            password_hash=consumed["password_hash"],
        )
