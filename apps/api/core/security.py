import hashlib
import ipaddress
import secrets
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional
from urllib.parse import urlparse

import jwt
from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, Header, Request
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
            return perm in self.scopes or "*" in self.scopes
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


def validate_external_url(url: str) -> str:
    """SSRF protection for user-supplied LLM provider base URLs."""
    parsed = urlparse(url.strip())
    settings = get_settings()
    allowed_schemes = ("https",) if settings.APP_ENV == "production" else ("https", "http")
    if parsed.scheme.lower() not in allowed_schemes:
        raise AppError(400, "invalid_provider_url", f"Provider URL scheme must be one of {allowed_schemes}.")
    if not parsed.hostname:
        raise AppError(400, "invalid_provider_url", "Provider URL must include a valid hostname.")

    host = parsed.hostname.lower()
    if host in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        raise AppError(400, "ssrf_blocked", "Loopback or metadata hostnames are not permitted.")

    def _check_ip(ip_str: str) -> None:
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise AppError(400, "ssrf_blocked", "Private, loopback, or link-local IP addresses are not permitted.")

    try:
        _check_ip(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                _check_ip(info[4][0])
        except AppError:
            raise
        except socket.gaierror:
            # Hostname cannot be resolved in offline/restricted env; scheme/host checks still apply
            pass

    return url.strip().rstrip("/")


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
    token_hash = hash_token(raw_token.strip())
    existing = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if not existing:
        raise AppError(401, "invalid_refresh_token", "Refresh token is invalid.")
    if existing.revoked_at is not None:
        # Reuse detection: revoke all active refresh tokens for this user
        db.query(RefreshToken).filter(
            RefreshToken.user_id == existing.user_id,
            RefreshToken.revoked_at.is_(None),
        ).update({"revoked_at": datetime.now(timezone.utc)})
        db.commit()
        raise AppError(401, "refresh_token_revoked", "Refresh token was revoked; all sessions invalidated.")
    if existing.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise AppError(401, "refresh_token_expired", "Refresh token has expired.")

    new_raw, new_row = issue_refresh_token(db, existing.user_id, existing.workspace_id)
    existing.revoked_at = datetime.now(timezone.utc)
    existing.replaced_by_id = new_row.id
    db.flush()
    return existing, new_raw, new_row


def revoke_refresh_token(db: Session, raw_token: str) -> None:
    token_hash = hash_token(raw_token.strip())
    existing = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
    if existing and existing.revoked_at is None:
        existing.revoked_at = datetime.now(timezone.utc)
        db.commit()


def issue_verification_token(db: Session, user_id: str, purpose: str, ttl_minutes: int = 30) -> str:
    raw = secrets.token_urlsafe(32)
    db.add(
        VerificationToken(
            user_id=user_id,
            purpose=purpose,
            token_hash=hash_token(raw),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes),
        )
    )
    db.flush()
    return raw


def consume_verification_token(db: Session, raw_token: str, purpose: str) -> VerificationToken:
    row = (
        db.query(VerificationToken)
        .filter(
            VerificationToken.token_hash == hash_token(raw_token.strip()),
            VerificationToken.purpose == purpose,
        )
        .first()
    )
    if not row or row.used_at is not None:
        raise AppError(400, "invalid_verification_token", "Verification token is invalid or already used.")
    if row.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        raise AppError(400, "expired_verification_token", "Verification token has expired.")
    row.used_at = datetime.now(timezone.utc)
    db.flush()
    return row


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        if payload.get("type") not in (None, "access"):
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
        if api_key.expires_at and api_key.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
            raise AppError(401, "expired_api_key", "API key has expired.")
        api_key.last_used_at = datetime.now(timezone.utc)
        db.commit()
        scopes = set(api_key.scopes or ["inspect:run"])
        return AuthContext(
            workspace_id=api_key.workspace_id,
            auth_type="api_key",
            role="developer",
            scopes=scopes,
            api_key_id=api_key.id,
        )

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        ws_id = x_workspace_id or payload.get("ws")
        user = db.query(User).filter(User.id == user_id, User.is_active.is_(True)).first()
        if not user:
            raise AppError(401, "user_not_found", "User account is inactive or missing.")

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
