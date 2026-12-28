from datetime import datetime, timezone
import re
import secrets
from typing import Optional
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core.config import get_settings
from core.database import get_db
from core.errors import AppError
from core.logging import get_logger, request_id_ctx
from core.pending_reg import (
    create_pending_registration,
    restore_pending_registration,
    rotate_pending_registration_otp,
    verify_and_consume_pending_registration,
)
from core.security import (
    AuthContext,
    ROLE_PERMISSIONS,
    create_access_token,
    get_auth_context,
    hash_password,
    issue_otp_token,
    issue_refresh_token,
    revoke_refresh_token,
    rotate_refresh_token,
    verify_otp_token,
    verify_password,
)
from models.entities import Membership, RefreshToken, User, Workspace
from schemas.api import (
    ForgotPasswordRequest,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    ResendOtpRequest,
    ResetPasswordRequest,
    VerifyEmailRequest,
)
from services.email_service import deliver_otp
from services.policy_service import create_default_policy, record_audit

router = APIRouter(prefix="/auth", tags=["Authentication"])
logger = get_logger("llm_guard.auth")


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    settings = get_settings()
    secure = settings.APP_ENV == "production"
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        key="lg_access_token",
        value=access_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )
    response.set_cookie(
        key="lg_refresh_token",
        value=refresh_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/v1/auth",
    )
    response.set_cookie(
        key="lg_csrf_token",
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    response.delete_cookie("lg_access_token", path="/")
    response.delete_cookie("lg_refresh_token", path="/v1/auth")
    response.delete_cookie("lg_csrf_token", path="/")


@router.post("/login")
def login(body: LoginRequest, response: Response, db: Session = Depends(get_db)):
    from core.middleware import (
        RateLimitBackendUnavailable,
        clear_failed_login_attempts,
        confirm_failed_login_attempt,
        release_account_login_attempt,
        reserve_account_login_attempt,
    )

    email = body.email.lower()
    try:
        reservation_token = reserve_account_login_attempt(email)
    except RateLimitBackendUnavailable as exc:
        msg = str(exc)
        if msg.startswith("THROTTLED:"):
            retry_after = int(msg.split(":", 1)[1])
            raise AppError(
                429,
                "account_rate_limited",
                "Too many failed sign-in attempts. Please try again later.",
                details={"retry_after_seconds": retry_after},
            ) from exc
        raise AppError(
            503,
            "rate_limit_unavailable",
            "Authentication is temporarily unavailable. Please retry shortly.",
        ) from exc

    keep_reservation = True
    try:
        user = db.query(User).filter(User.email == email).first()
        if not user or not verify_password(body.password, user.password_hash):
            # Promote the reserved slot to a completed failure entry
            confirm_failed_login_attempt(email, reservation_token)
            raise AppError(401, "invalid_credentials", "Invalid email or password.")
        if not user.is_active:
            keep_reservation = False
            raise AppError(403, "account_disabled", "User account is disabled.")
        if not user.email_verified:
            keep_reservation = False
            raise AppError(
                403,
                "email_not_verified",
                "Account is not verified. Please complete email OTP verification first.",
            )

        memberships = db.query(Membership).filter(Membership.user_id == user.id).all()
        if not memberships:
            keep_reservation = False
            raise AppError(403, "no_workspace", "User does not belong to any workspace.")

        # Clear ONLY completed failures + this request's own reservation (preserving other active checks)
        clear_failed_login_attempts(email, own_token=reservation_token)
        keep_reservation = False
        primary = memberships[0]
        ws = db.query(Workspace).filter(Workspace.id == primary.workspace_id).first()
        access_token = create_access_token(user.id, user.email, primary.workspace_id)
        refresh_token, _ = issue_refresh_token(db, user.id, primary.workspace_id)
        db.commit()
        _set_auth_cookies(response, access_token, refresh_token)
    except AppError:
        raise
    except Exception:
        keep_reservation = False
        raise
    finally:
        if not keep_reservation:
            release_account_login_attempt(email, reservation_token)

    return {
        "token_type": "cookie",
        "expires_in": get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": {
            "id": user.id,
            "email": user.email,
            "name": user.name,
            "email_verified": user.email_verified,
            "role": primary.role,
            "permissions": sorted(ROLE_PERMISSIONS.get(primary.role, set())),
        },
        "workspace": {
            "id": ws.id if ws else primary.workspace_id,
            "name": ws.name if ws else "Workspace",
            "slug": ws.slug if ws else "workspace",
        },
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/register", status_code=201)
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    email = body.email.lower()
    if db.query(User).filter(User.email == email).first():
        raise AppError(409, "email_exists", "An account with this email already exists.")

    # Account & workspace are NOT created yet — store Argon2id + HMAC-OTP pending signup only
    otp, previous_snapshot = create_pending_registration(
        email=email,
        name=body.name,
        password=body.password,
        workspace_name=body.workspace_name,
    )
    try:
        deliver_otp(email, otp, "email_verify")
    except Exception:
        restore_pending_registration(email, previous_snapshot)
        raise

    return {
        "requires_verification": True,
        "account_created": False,
        "email": email,
        "message": "Verification code sent. Your account will be created only after successful OTP verification.",
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/verify-email")
def verify_email(body: VerifyEmailRequest, db: Session = Depends(get_db)):
    email = body.email.lower()
    existing_user = db.query(User).filter(User.email == email).first()

    # Legacy path: existing unverified user (e.g. invited workspace member)
    if existing_user:
        if existing_user.email_verified:
            raise AppError(400, "already_verified", "Email is already verified. Please sign in.")
        verify_otp_token(db, existing_user.id, "email_verify", body.otp)
        existing_user.email_verified = True
        db.commit()
        return {
            "email_verified": True,
            "account_created": False,
            "message": "Email verified successfully. You may now sign in.",
            "request_id": request_id_ctx.get("-"),
        }

    # Primary signup path: create User + Workspace + Membership + default Policy ONLY after OTP succeeds
    pending = verify_and_consume_pending_registration(email, body.otp)
    if pending is None:
        raise AppError(400, "invalid_otp", "Invalid or expired verification code.")

    user = User(
        email=pending.email,
        name=pending.name,
        password_hash=pending.password_hash,
        is_active=True,
        email_verified=True,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppError(409, "email_exists", "An account with this email already exists.") from exc

    base_slug = re.sub(r"[^a-z0-9]+", "-", pending.workspace_name.lower()).strip("-") or "workspace"
    slug = f"{base_slug}-{user.id[:6]}"
    ws = Workspace(name=pending.workspace_name, slug=slug, fail_mode="closed")
    db.add(ws)
    db.flush()

    db.add(Membership(user_id=user.id, workspace_id=ws.id, role="owner"))
    create_default_policy(db, ws.id, user_id=user.id)
    record_audit(db, ws.id, user.id, user.email, "workspace.created", "workspace", ws.id)
    db.commit()

    return {
        "email_verified": True,
        "account_created": True,
        "message": "Email verified and account created successfully. You may now sign in.",
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/resend-otp")
def resend_otp(body: ResendOtpRequest, db: Session = Depends(get_db)):
    email = body.email.lower()
    if body.purpose == "email_verify":
        rotated = rotate_pending_registration_otp(email)
        if rotated is not None:
            otp, previous_snapshot = rotated
            try:
                deliver_otp(email, otp, "email_verify")
            except Exception:
                restore_pending_registration(email, previous_snapshot)
                raise
            return {
                "message": "If an eligible account exists for that email, a verification code has been sent.",
                "request_id": request_id_ctx.get("-"),
            }

    user = db.query(User).filter(User.email == email).first()
    if user and user.is_active:
        if body.purpose == "email_verify" and user.email_verified:
            return {
                "message": "If an eligible account exists for that email, a verification code has been sent.",
                "request_id": request_id_ctx.get("-"),
            }
        if body.purpose == "password_reset" and not user.email_verified:
            return {
                "message": "If an eligible account exists for that email, a verification code has been sent.",
                "request_id": request_id_ctx.get("-"),
            }
        otp = issue_otp_token(db, user.id, body.purpose)
        try:
            deliver_otp(user.email, otp, body.purpose)
        except Exception:
            db.rollback()
            raise
        db.commit()

    return {
        "message": "If an eligible account exists for that email, a verification code has been sent.",
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/refresh")
def refresh_session(
    request: Request,
    response: Response,
    body: Optional[RefreshRequest] = None,
    db: Session = Depends(get_db),
):
    raw_rt = (body.refresh_token if body and body.refresh_token else None) or request.cookies.get("lg_refresh_token")
    if not raw_rt:
        raise AppError(401, "missing_refresh_token", "Refresh token is required.")
    old_row, new_refresh, _ = rotate_refresh_token(db, raw_rt)
    user = (
        db.query(User)
        .filter(User.id == old_row.user_id, User.is_active.is_(True), User.email_verified.is_(True))
        .first()
    )
    if not user:
        db.rollback()
        raise AppError(401, "user_not_found", "User account is inactive, unverified, or missing.")

    access_token = create_access_token(user.id, user.email, old_row.workspace_id)
    db.commit()
    _set_auth_cookies(response, access_token, new_refresh)
    return {
        "token_type": "cookie",
        "expires_in": get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    body: Optional[RefreshRequest] = None,
    db: Session = Depends(get_db),
):
    raw_rt = (body.refresh_token if body and body.refresh_token else None) or request.cookies.get("lg_refresh_token")
    if raw_rt:
        revoke_refresh_token(db, raw_rt)
    _clear_auth_cookies(response)
    return {"status": "logged_out", "request_id": request_id_ctx.get("-")}


@router.post("/forgot-password")
def forgot_password(body: ForgotPasswordRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == body.email.lower()).first()
    # Password reset is strictly separated from unverified email verification.
    # Suppress cooldown errors publicly so responses do not reveal account existence.
    if user and user.is_active and user.email_verified:
        try:
            otp = issue_otp_token(db, user.id, "password_reset")
            deliver_otp(user.email, otp, "password_reset")
            db.commit()
        except AppError as exc:
            db.rollback()
            if exc.code != "otp_cooldown":
                raise
        except Exception:
            db.rollback()
            raise

    return {
        "message": "If a verified account exists for that email, a 6-digit recovery OTP has been sent.",
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/reset-password")
def reset_password(body: ResetPasswordRequest, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == body.email.lower()).with_for_update().first()
    if not user or not user.is_active or not user.email_verified:
        raise AppError(400, "invalid_otp", "Invalid or expired recovery code.")
    verify_otp_token(db, user.id, "password_reset", body.otp)
    user.password_hash = hash_password(body.new_password)
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id,
        RefreshToken.revoked_at.is_(None),
    ).update({"revoked_at": datetime.now(timezone.utc)})
    db.commit()
    _clear_auth_cookies(response)
    return {"status": "password_reset", "request_id": request_id_ctx.get("-")}


@router.get("/me")
def me(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    ws = db.query(Workspace).filter(Workspace.id == auth.workspace_id).first()
    user_obj = db.query(User).filter(User.id == auth.user_id).first() if auth.user_id else None
    return {
        "user": {
            "id": auth.user_id,
            "email": auth.user_email,
            "name": auth.user_name,
            "email_verified": user_obj.email_verified if user_obj else False,
            "role": auth.role,
            "auth_type": auth.auth_type,
            "permissions": sorted(auth.scopes),
        },
        "workspace": {
            "id": ws.id if ws else auth.workspace_id,
            "name": ws.name if ws else "Workspace",
            "slug": ws.slug if ws else "",
        },
        "request_id": request_id_ctx.get("-"),
    }
