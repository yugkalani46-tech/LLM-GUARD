import hashlib
import hmac
import ipaddress
import secrets
import socket
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional
from urllib.parse import urlparse

import jwt
from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, Header, Request
from sqlalchemy import update
from sqlalchemy.orm import Session

from core.config import get_settings
from core.database import get_db
from core.errors import AppError
from models.entities import ApiKey, Membership, RefreshToken, User, VerificationToken

_argon2 = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Argon2Type.ID,
)

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "owner": {
        "dashboard:read",
        "inspect:run",
        "playground:run",
        "events:read",
        "reviews:resolve",
        "policies:read",
        "policies:write",
        "benchmarks:read",
        "benchmarks:run",
        "threats:read",
        "apikeys:read",
        "apikeys:write",
        "providers:read",
        "providers:write",
        "workspace:read",
        "workspace:write",
        "members:read",
        "members:write",
        "audit:read",
    },
    "admin": {
        "dashboard:read",
        "inspect:run",
        "playground:run",
        "events:read",
        "reviews:resolve",
        "policies:read",
        "policies:write",
        "benchmarks:read",
        "benchmarks:run",
        "threats:read",
        "apikeys:read",
        "apikeys:write",
        "providers:read",
        "providers:write",
        "workspace:read",
        "workspace:write",
        "members:read",
        "members:write",
        "audit:read",
    },
    "analyst": {
        "dashboard:read",
        "playground:run",
        "events:read",
        "reviews:resolve",
        "policies:read",
        "benchmarks:read",
        "benchmarks:run",
        "threats:read",
        "workspace:read",
        "audit:read",
    },
    "developer": {
        "dashboard:read",
        "inspect:run",
        "playground:run",
        "events:read",
        "policies:read",
        "benchmarks:read",
        "threats:read",
        "apikeys:read",
        "apikeys:write",
        "providers:read",
        "providers:write",
        "workspace:read",
    },
    "viewer": {
        "dashboard:read",
        "events:read",
        "policies:read",
        "benchmarks:read",
        "threats:read",
        "workspace:read",
    },
}

ALL_VALID_SCOPES: set[str] = set().union(*ROLE_PERMISSIONS.values())


@dataclass
class AuthContext:
    workspace_id: str
    auth_type: str  # "jwt" | "api_key"
    role: str
    scopes: set[str]
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    user_name: Optional[str] = None
    api_key_id: Optional[str] = None

    def has_permission(self, perm: str) -> bool:
        if self.auth_type == "api_key":
            return perm in self.scopes
        return perm in ROLE_PERMISSIONS.get(self.role, set())


def hash_password(password: str) -> str:
    return _argon2.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _argon2.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _hash_otp(row_id: str, user_id: str, purpose: str, otp: str) -> str:
    settings = get_settings()
    msg = f"{row_id}:{user_id}:{purpose}:{otp}".encode("utf-8")
    return hmac.new(settings.JWT_SECRET.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def hash_api_key(raw_key: str) -> str:
    return hash_token(raw_key)


def generate_api_key() -> tuple[str, str, str]:
    """Returns (raw_key, key_prefix, key_hash). Raw key is shown once only."""
    token = secrets.token_urlsafe(32)
    raw_key = f"lg_live_{token}"
    prefix = raw_key[:14]
    return raw_key, prefix, hash_api_key(raw_key)


def _get_fernet() -> Fernet:
    settings = get_settings()
    try:
        return Fernet(settings.CREDENTIAL_ENCRYPTION_KEY.encode("ascii"))
    except Exception as exc:
        raise AppError(500, "encryption_config_error", "Invalid credential encryption key configuration.") from exc


def encrypt_secret(plaintext: str) -> str:
    """Authenticated encryption (Fernet: AES-128-CBC + HMAC-SHA256) for provider API keys."""
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    try:
        return _get_fernet().decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise AppError(500, "credential_decrypt_failed", "Stored provider credential could not be decrypted.") from exc


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_ALIBABA_IMDS_NETWORK = ipaddress.ip_network("100.100.100.200/32")
_SPECIAL_IPV6_BLOCKED_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),     # NAT64 well-known prefix (RFC 6052)
    ipaddress.ip_network("64:ff9b:1::/48"),   # NAT64 local-use prefix (RFC 8215)
    ipaddress.ip_network("2002::/16"),        # 6to4 relay prefix (can embed private IPv4)
    ipaddress.ip_network("2001::/32"),        # Teredo tunneling prefix
)


def _assert_public_ip(ip_str: str) -> None:
    clean_ip = ip_str.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(clean_ip)
    mapped = getattr(ip_obj, "ipv4_mapped", None)
    if mapped is not None:
        _assert_public_ip(str(mapped))
        return
    if (
        isinstance(ip_obj, ipaddress.IPv6Address)
        and any(ip_obj in net for net in _SPECIAL_IPV6_BLOCKED_NETWORKS)
    ):
        raise AppError(400, "ssrf_blocked", "Transition or NAT64 IPv6 addresses are not permitted.")
    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (isinstance(ip_obj, ipaddress.IPv4Address) and (ip_obj in _CGNAT_NETWORK or ip_obj in _ALIBABA_IMDS_NETWORK))
    ):
        raise AppError(400, "ssrf_blocked", "Private, loopback, or link-local IP addresses are not permitted.")


def validate_external_url(url: str, resolve_dns: bool = False) -> str:
    """SSRF & DNS-rebinding protection for user-supplied LLM provider base URLs."""
    raw = url.strip()
    parsed = urlparse(raw)
    settings = get_settings()
    allowed_schemes = ("https",) if settings.APP_ENV == "production" else ("https", "http")
    if parsed.scheme.lower() not in allowed_schemes:
        raise AppError(400, "invalid_provider_url", f"Provider URL scheme must be one of {allowed_schemes}.")
    if parsed.username or parsed.password:
        raise AppError(400, "invalid_provider_url", "Provider URL must not contain embedded credentials.")
    if not parsed.hostname:
        raise AppError(400, "invalid_provider_url", "Provider URL must include a valid hostname.")

    host = parsed.hostname.lower().rstrip(".")
    if not host or host in (
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "169.254.169.254",
    ) or host.endswith(".local") or host.endswith(".internal"):
        raise AppError(400, "ssrf_blocked", "Loopback, local, or metadata hostnames are not permitted.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise AppError(400, "invalid_provider_url", "Provider URL contains an invalid port.") from exc

    try:
        _assert_public_ip(host)
    except ValueError:
        try:
            port = explicit_port or (443 if parsed.scheme.lower() == "https" else 80)
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if not infos and resolve_dns:
                raise AppError(400, "ssrf_dns_failed", "Provider hostname did not resolve to any address.")
            for info in infos:
                _assert_public_ip(info[4][0])
        except AppError:
            raise
        except socket.gaierror as exc:
            if resolve_dns:
                raise AppError(400, "ssrf_dns_failed", "Provider hostname DNS resolution failed.") from exc

    return raw.rstrip("/")


def create_access_token(user_id: str, email: str, workspace_id: str) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "ws": workspace_id,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def issue_refresh_token(db: Session, user_id: str, workspace_id: str) -> tuple[str, RefreshToken]:
    settings = get_settings()
    raw = f"lg_rt_{secrets.token_urlsafe(48)}"
    row = RefreshToken(
        user_id=user_id,
        workspace_id=workspace_id,
        token_hash=hash_token(raw),
        expires_at=datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(row)
    db.flush()
    return raw, row


def rotate_refresh_token(db: Session, raw_token: str) -> tuple[RefreshToken, str, RefreshToken]:
    now = datetime.now(timezone.utc)
    token_hash = hash_token(raw_token.strip())
    existing = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if not existing:
        raise AppError(401, "invalid_refresh_token", "Refresh token is invalid.")
    if existing.revoked_at is not None:
        # Reuse detection: revoke all active refresh tokens for this user
        db.query(RefreshToken).filter(
            RefreshToken.user_id == existing.user_id,
            RefreshToken.revoked_at.is_(None),
        ).update({"revoked_at": now})
        db.commit()
        raise AppError(401, "refresh_token_revoked", "Refresh token was revoked; all sessions invalidated.")
    exp = existing.expires_at.replace(tzinfo=timezone.utc) if existing.expires_at.tzinfo is None else existing.expires_at
    if exp < now:
        raise AppError(401, "refresh_token_expired", "Refresh token has expired.")

    new_raw, new_row = issue_refresh_token(db, existing.user_id, existing.workspace_id)
    # Atomic compare-and-swap revocation to prevent concurrent refresh-token reuse race
    res = db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == existing.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now, replaced_by_id=new_row.id)
    )
    if res.rowcount != 1:
        db.rollback()
        db.query(RefreshToken).filter(
            RefreshToken.user_id == existing.user_id,
            RefreshToken.revoked_at.is_(None),
        ).update({"revoked_at": now})
        db.commit()
        raise AppError(401, "refresh_token_revoked", "Refresh token was already used; all sessions invalidated.")

    db.flush()
    return existing, new_raw, new_row


def revoke_refresh_token(db: Session, raw_token: str) -> None:
    token_hash = hash_token(raw_token.strip())
    existing = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if existing and existing.revoked_at is None:
        existing.revoked_at = datetime.now(timezone.utc)
        db.commit()


def generate_otp_code() -> str:
    """Cryptographically unpredictable 6-digit OTP code."""
    return f"{secrets.randbelow(1_000_000):06d}"


def issue_otp_token(db: Session, user_id: str, purpose: str) -> str:
    settings = get_settings()

    # Serialize OTP issuance per user via PostgreSQL owner-row lock (covers first issuance too)
    db.query(User).filter(User.id == user_id).with_for_update().first()

    # Capture timestamp AFTER acquiring lock so lock waits never skew cooldown or expiry
    now = datetime.now(timezone.utc)

    # 1. Enforce resend cooldown across the most recent OTP issued for this user+purpose
    latest = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.user_id == user_id,
            VerificationToken.purpose == purpose,
        )
        .order_by(VerificationToken.created_at.desc())
        .first()
    )
    if latest:
        created = latest.created_at.replace(tzinfo=timezone.utc) if latest.created_at.tzinfo is None else latest.created_at
        elapsed = (now - created).total_seconds()
        if elapsed < settings.OTP_RESEND_COOLDOWN_SECONDS:
            wait_sec = max(1, int(settings.OTP_RESEND_COOLDOWN_SECONDS - elapsed))
            raise AppError(
                429,
                "otp_cooldown",
                f"Please wait {wait_sec} seconds before requesting a new verification code.",
                details={"retry_after_seconds": wait_sec},
            )

    # 2. Invalidate any previous unused OTPs for this user and purpose
    db.query(VerificationToken).filter(
        VerificationToken.user_id == user_id,
        VerificationToken.purpose == purpose,
        VerificationToken.used_at.is_(None),
    ).update({"used_at": now})

    row_id = str(uuid.uuid4())
    otp = generate_otp_code()
    token_hash = _hash_otp(row_id, user_id, purpose, otp)
    db.add(
        VerificationToken(
            id=row_id,
            user_id=user_id,
            purpose=purpose,
            token_hash=token_hash,
            attempts=0,
            max_attempts=settings.OTP_MAX_ATTEMPTS,
            expires_at=now + timedelta(seconds=settings.OTP_EXPIRY_SECONDS),
        )
    )
    db.flush()
    return otp


def verify_otp_token(db: Session, user_id: str, purpose: str, otp_input: str) -> VerificationToken:
    # Match lock order with issue_otp_token and reset_password: always lock User before VerificationToken
    db.query(User).filter(User.id == user_id).with_for_update().first()
    row = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.user_id == user_id,
            VerificationToken.purpose == purpose,
            VerificationToken.used_at.is_(None),
        )
        .order_by(VerificationToken.created_at.desc())
        .with_for_update()
        .first()
    )
    # Capture timestamp AFTER both blocking reads so expiry check cannot use a stale pre-lock clock
    now = datetime.now(timezone.utc)
    if not row:
        raise AppError(400, "invalid_otp", "Invalid or expired verification code.")

    exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
    if exp < now:
        db.execute(
            update(VerificationToken)
            .where(VerificationToken.id == row.id, VerificationToken.used_at.is_(None))
            .values(used_at=now)
        )
        db.commit()
        raise AppError(400, "expired_otp", "Verification code has expired. Please request a new one.")

    if row.attempts >= row.max_attempts:
        db.execute(
            update(VerificationToken)
            .where(VerificationToken.id == row.id, VerificationToken.used_at.is_(None))
            .values(used_at=now)
        )
        db.commit()
        raise AppError(429, "otp_max_attempts", "Maximum verification attempts exceeded. Please request a new code.")

    expected_hash = _hash_otp(row.id, user_id, purpose, otp_input.strip())
    if not hmac.compare_digest(row.token_hash, expected_hash):
        # Atomic attempt increment under Read Committed isolation
        inc = db.execute(
            update(VerificationToken)
            .where(
                VerificationToken.id == row.id,
                VerificationToken.used_at.is_(None),
                VerificationToken.attempts < VerificationToken.max_attempts,
            )
            .values(attempts=VerificationToken.attempts + 1)
        )
        if inc.rowcount != 1:
            db.rollback()
            raise AppError(429, "otp_max_attempts", "Maximum verification attempts exceeded. Please request a new code.")
        db.flush()
        db.refresh(row)
        if row.attempts >= row.max_attempts:
            db.execute(
                update(VerificationToken)
                .where(VerificationToken.id == row.id, VerificationToken.used_at.is_(None))
                .values(used_at=now)
            )
            db.commit()
            raise AppError(
                429,
                "otp_max_attempts",
                "Maximum verification attempts exceeded. Please request a new code.",
            )
        db.commit()
        raise AppError(400, "invalid_otp", "Invalid or expired verification code.")

    # Atomic single-use consumption (prevents concurrent replay)
    consumed = db.execute(
        update(VerificationToken)
        .where(
            VerificationToken.id == row.id,
            VerificationToken.used_at.is_(None),
            VerificationToken.attempts < VerificationToken.max_attempts,
        )
        .values(used_at=now)
    )
    if consumed.rowcount != 1:
        db.rollback()
        raise AppError(400, "invalid_otp", "Invalid or expired verification code.")
    db.flush()
    return row


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["exp", "sub", "type"]},
        )
        if payload.get("type") != "access":
            raise AppError(401, "invalid_token", "Invalid token type.")
        return payload
    except jwt.ExpiredSignatureError as exc:
        raise AppError(401, "token_expired", "Authentication token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise AppError(401, "invalid_token", "Invalid authentication token.") from exc


def get_auth_context(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
    x_workspace_id: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthContext:
    if x_api_key:
        key_hash = hash_api_key(x_api_key.strip())
        api_key = db.query(ApiKey).filter(ApiKey.key_hash == key_hash).first()
        if not api_key or api_key.revoked_at is not None:
            raise AppError(401, "invalid_api_key", "API key is invalid or revoked.")
        now = datetime.now(timezone.utc)
        if api_key.expires_at:
            exp = api_key.expires_at.replace(tzinfo=timezone.utc) if api_key.expires_at.tzinfo is None else api_key.expires_at
            if exp < now:
                raise AppError(401, "expired_api_key", "API key has expired.")
        if x_workspace_id and x_workspace_id.strip() != api_key.workspace_id:
            raise AppError(403, "workspace_access_denied", "API key is not valid for the requested workspace.")

        should_touch = api_key.last_used_at is None or (
            now - (
                api_key.last_used_at.replace(tzinfo=timezone.utc)
                if api_key.last_used_at.tzinfo is None
                else api_key.last_used_at
            )
        ).total_seconds() >= 60
        if should_touch:
            api_key.last_used_at = now
            db.commit()

        raw_scopes = set(api_key.scopes or ["inspect:run"])
        scopes = raw_scopes & ALL_VALID_SCOPES
        return AuthContext(
            workspace_id=api_key.workspace_id,
            auth_type="api_key",
            role="developer",
            scopes=scopes,
            api_key_id=api_key.id,
        )

    bearer_token: Optional[str] = None
    if authorization and authorization.lower().startswith("bearer "):
        bearer_token = authorization[7:].strip()
    elif request.cookies.get("lg_access_token"):
        bearer_token = request.cookies.get("lg_access_token", "").strip()

    if bearer_token:
        payload = decode_access_token(bearer_token)
        user_id = payload.get("sub")
        ws_id = x_workspace_id or payload.get("ws")
        user = (
            db.query(User)
            .filter(User.id == user_id, User.is_active.is_(True), User.email_verified.is_(True))
            .first()
        )
        if not user:
            raise AppError(401, "user_not_found", "User account is inactive, unverified, or missing.")

        membership_q = db.query(Membership).filter(Membership.user_id == user.id)
        membership = (
            membership_q.filter(Membership.workspace_id == ws_id).first()
            if ws_id
            else membership_q.first()
        )
        if not membership:
            raise AppError(403, "workspace_access_denied", "No access to the requested workspace.")

        return AuthContext(
            workspace_id=membership.workspace_id,
            auth_type="jwt",
            role=membership.role,
            scopes=ROLE_PERMISSIONS.get(membership.role, set()),
            user_id=user.id,
            user_email=user.email,
            user_name=user.name,
        )

    raise AppError(401, "authentication_required", "Missing Bearer token or X-API-Key header.")


def require_permission(permission: str):
    def _dep(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not auth.has_permission(permission):
            raise AppError(
                403,
                "forbidden",
                f"Insufficient permissions: '{permission}' required.",
            )
        return auth

    return _dep


def require_any_permission(permissions: Iterable[str]):
    perms = list(permissions)

    def _dep(auth: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not any(auth.has_permission(p) for p in perms):
            raise AppError(
                403,
                "forbidden",
                f"Insufficient permissions: one of {perms} required.",
            )
        return auth

    return _dep
