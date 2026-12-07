import re
import secrets
from typing import Optional
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from core.config import get_settings
from core.database import get_db
from core.errors import AppError
from core.logging import get_logger, request_id_ctx
from core.security import (
    AuthContext,
    ROLE_PERMISSIONS,
    create_access_token,
    get_auth_context,
    hash_password,
    issue_refresh_token,
    revoke_refresh_token,
    rotate_refresh_token,
    verify_password,
)
from models.entities import Membership, User, Workspace
from schemas.api import LoginRequest, RefreshRequest, RegisterRequest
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
    user = db.query(User).filter(User.email == body.email.lower()).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise AppError(401, "invalid_credentials", "Invalid email or password.")
    if not user.is_active:
        raise AppError(403, "account_disabled", "User account is disabled.")

    memberships = db.query(Membership).filter(Membership.user_id == user.id).all()
    if not memberships:
        raise AppError(403, "no_workspace", "User does not belong to any workspace.")

    primary = memberships[0]
    ws = db.query(Workspace).filter(Workspace.id == primary.workspace_id).first()
    access_token = create_access_token(user.id, user.email, primary.workspace_id)
    refresh_token, _ = issue_refresh_token(db, user.id, primary.workspace_id)
    db.commit()
    _set_auth_cookies(response, access_token, refresh_token)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": {
            "id": user.id,
            "email": user.email,
            "name": user.name,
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
def register(body: RegisterRequest, response: Response, db: Session = Depends(get_db)):
    email = body.email.lower()
    if db.query(User).filter(User.email == email).first():
        raise AppError(409, "email_exists", "An account with this email already exists.")

    user = User(
        email=email,
        name=body.name.strip(),
        password_hash=hash_password(body.password),
        is_active=True,
        email_verified=True,
    )
    db.add(user)
    db.flush()

    ws_name = body.workspace_name or f"{body.name.split()[0]}'s Workspace"
    base_slug = re.sub(r"[^a-z0-9]+", "-", ws_name.lower()).strip("-") or "workspace"
    slug = f"{base_slug}-{user.id[:6]}"
    ws = Workspace(name=ws_name, slug=slug, fail_mode="closed")
    db.add(ws)
    db.flush()

    db.add(Membership(user_id=user.id, workspace_id=ws.id, role="owner"))
    create_default_policy(db, ws.id, user_id=user.id)
    record_audit(db, ws.id, user.id, user.email, "workspace.created", "workspace", ws.id)

    access_token = create_access_token(user.id, user.email, ws.id)
    refresh_token, _ = issue_refresh_token(db, user.id, ws.id)
    db.commit()
    _set_auth_cookies(response, access_token, refresh_token)

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": get_settings().ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": {
            "id": user.id,
            "email": user.email,
            "name": user.name,
            "role": "owner",
            "permissions": sorted(ROLE_PERMISSIONS["owner"]),
        },
        "workspace": {"id": ws.id, "name": ws.name, "slug": ws.slug},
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
    user = db.query(User).filter(User.id == old_row.user_id, User.is_active.is_(True)).first()
    if not user:
        raise AppError(401, "user_not_found", "User account is inactive or missing.")

    access_token = create_access_token(user.id, user.email, old_row.workspace_id)
    db.commit()
    _set_auth_cookies(response, access_token, new_refresh)
    return {
        "access_token": access_token,
        "refresh_token": new_refresh,
        "token_type": "bearer",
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


@router.get("/me")
def me(auth: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    ws = db.query(Workspace).filter(Workspace.id == auth.workspace_id).first()
    return {
        "user": {
            "id": auth.user_id,
            "email": auth.user_email,
            "name": auth.user_name,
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
