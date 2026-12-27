from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session, joinedload

from core.database import get_db
from core.errors import AppError
from core.logging import request_id_ctx
from core.security import (
    ALL_VALID_SCOPES,
    AuthContext,
    encrypt_secret,
    generate_api_key,
    hash_password,
    require_permission,
    validate_external_url,
)
from models.entities import (
    ApiKey,
    AuditLog,
    BenchmarkRun,
    Membership,
    Policy,
    PolicyVersion,
    ProviderCredential,
    RefreshToken,
    SecurityEvent,
    User,
    Workspace,
)
from engine import ENGINE_VERSION
from sqlalchemy.orm import selectinload
from schemas.api import (
    CreateApiKeyRequest,
    CreateProviderCredentialRequest,
    InviteMemberRequest,
    UpdateMemberRoleRequest,
    UpdateProviderCredentialRequest,
    UpdateWorkspaceRequest,
)
from services.policy_service import record_audit

router = APIRouter(tags=["Workspace & Settings"])


@router.get("/api-keys")
def list_api_keys(
    auth: AuthContext = Depends(require_permission("apikeys:read")),
    db: Session = Depends(get_db),
):
    keys = (
        db.query(ApiKey)
        .filter(ApiKey.workspace_id == auth.workspace_id)
        .order_by(ApiKey.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": k.id,
                "name": k.name,
                "key_prefix": k.key_prefix,
                "scopes": k.scopes,
                "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                "expires_at": k.expires_at.isoformat() if k.expires_at else None,
                "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
                "created_at": k.created_at.isoformat(),
            }
            for k in keys
        ],
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/api-keys", status_code=201)
def create_api_key(
    body: CreateApiKeyRequest,
    auth: AuthContext = Depends(require_permission("apikeys:write")),
    db: Session = Depends(get_db),
):
    requested_scopes = [s.strip() for s in body.scopes if s and s.strip()]
    if not requested_scopes:
        raise AppError(422, "invalid_scope", "At least one valid API key scope is required.")
    invalid_scopes = [s for s in requested_scopes if s not in ALL_VALID_SCOPES]
    if invalid_scopes:
        raise AppError(422, "invalid_scope", f"Unsupported API key scopes: {invalid_scopes}")
    disallowed = [s for s in requested_scopes if not auth.has_permission(s)]
    if disallowed:
        raise AppError(
            403,
            "scope_escalation_denied",
            f"Cannot grant API key scopes exceeding caller permissions: {disallowed}",
        )

    raw_key, prefix, key_hash = generate_api_key()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=body.expires_in_days)
        if body.expires_in_days
        else None
    )
    api_key = ApiKey(
        workspace_id=auth.workspace_id,
        created_by_user_id=auth.user_id,
        name=body.name.strip(),
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=sorted(set(requested_scopes)),
        expires_at=expires_at,
    )
    db.add(api_key)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "apikey.created", "api_key", api_key.id,
        {"name": api_key.name, "key_prefix": prefix, "scopes": api_key.scopes},
    )
    db.commit()
    db.refresh(api_key)

    return {
        "api_key": {
            "id": api_key.id,
            "name": api_key.name,
            "key_prefix": api_key.key_prefix,
            "scopes": api_key.scopes,
            "created_at": api_key.created_at.isoformat(),
            # Secret returned ONCE on creation and never stored or displayed again
            "secret": raw_key,
        },
        "request_id": request_id_ctx.get("-"),
    }


@router.delete("/api-keys/{key_id}")
def revoke_api_key(
    key_id: str,
    auth: AuthContext = Depends(require_permission("apikeys:write")),
    db: Session = Depends(get_db),
):
    key = db.query(ApiKey).filter(ApiKey.id == key_id, ApiKey.workspace_id == auth.workspace_id).first()
    if not key:
        raise AppError(404, "api_key_not_found", "API key not found.")
    key.revoked_at = datetime.now(timezone.utc)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "apikey.revoked", "api_key", key.id, {"key_prefix": key.key_prefix},
    )
    db.commit()
    return {"id": key.id, "revoked_at": key.revoked_at.isoformat(), "request_id": request_id_ctx.get("-")}


@router.get("/workspace")
def get_workspace(
    auth: AuthContext = Depends(require_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    ws = db.query(Workspace).filter(Workspace.id == auth.workspace_id).first()
    if not ws:
        raise AppError(404, "workspace_not_found", "Workspace not found.")
    return {
        "workspace": {
            "id": ws.id,
            "name": ws.name,
            "slug": ws.slug,
            "fail_mode": ws.fail_mode,
            "raw_capture_enabled": ws.raw_capture_enabled,
            "retention_days": ws.retention_days,
            "notification_email": ws.notification_email,
            "alert_on_block": ws.alert_on_block,
            "created_at": ws.created_at.isoformat(),
        },
        "request_id": request_id_ctx.get("-"),
    }


@router.patch("/workspace")
def update_workspace(
    body: UpdateWorkspaceRequest,
    auth: AuthContext = Depends(require_permission("workspace:write")),
    db: Session = Depends(get_db),
):
    ws = db.query(Workspace).filter(Workspace.id == auth.workspace_id).first()
    if not ws:
        raise AppError(404, "workspace_not_found", "Workspace not found.")
    for field in ("name", "fail_mode", "raw_capture_enabled", "retention_days", "notification_email", "alert_on_block"):
        val = getattr(body, field)
        if val is not None:
            setattr(ws, field, val)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "workspace.updated", "workspace", ws.id,
    )
    db.commit()
    return {
        "workspace": {
            "id": ws.id,
            "name": ws.name,
            "slug": ws.slug,
            "fail_mode": ws.fail_mode,
            "raw_capture_enabled": ws.raw_capture_enabled,
            "retention_days": ws.retention_days,
            "notification_email": ws.notification_email,
            "alert_on_block": ws.alert_on_block,
        },
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/members")
def list_members(
    auth: AuthContext = Depends(require_permission("members:read")),
    db: Session = Depends(get_db),
):
    mems = (
        db.query(Membership)
        .options(joinedload(Membership.user))
        .filter(Membership.workspace_id == auth.workspace_id)
        .all()
    )
    items = []
    for m in mems:
        u = m.user
        items.append({
            "id": m.id,
            "user_id": u.id,
            "email": u.email,
            "name": u.name,
            "role": m.role,
            "created_at": m.created_at.isoformat(),
        })
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.post("/members", status_code=201)
def add_member(
    body: InviteMemberRequest,
    auth: AuthContext = Depends(require_permission("members:write")),
    db: Session = Depends(get_db),
):
    if body.role == "owner" and auth.role != "owner":
        raise AppError(403, "forbidden", "Only a workspace owner can invite or assign the owner role.")
    email = body.email.lower()
    user = db.query(User).filter(User.email == email).first()
    if not user:
        user = User(
            email=email,
            name=body.name.strip(),
            password_hash=hash_password(body.password),
            is_active=True,
            email_verified=False,
        )
        db.add(user)
        db.flush()

    existing = (
        db.query(Membership)
        .filter(Membership.user_id == user.id, Membership.workspace_id == auth.workspace_id)
        .first()
    )
    if existing:
        raise AppError(409, "member_exists", "User is already a member of this workspace.")

    mem = Membership(user_id=user.id, workspace_id=auth.workspace_id, role=body.role)
    db.add(mem)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "member.added", "membership", mem.id, {"email": email, "role": body.role},
    )
    db.commit()
    return {
        "member": {
            "id": mem.id,
            "user_id": user.id,
            "email": user.email,
            "name": user.name,
            "role": mem.role,
        },
        "request_id": request_id_ctx.get("-"),
    }


@router.patch("/members/{member_id}")
def update_member_role(
    member_id: str,
    body: UpdateMemberRoleRequest,
    auth: AuthContext = Depends(require_permission("members:write")),
    db: Session = Depends(get_db),
):
    mem = (
        db.query(Membership)
        .filter(Membership.id == member_id, Membership.workspace_id == auth.workspace_id)
        .first()
    )
    if not mem:
        raise AppError(404, "member_not_found", "Workspace member not found.")
    if (body.role == "owner" or mem.role == "owner") and auth.role != "owner":
        raise AppError(403, "forbidden", "Only a workspace owner can assign or modify the owner role.")
    if mem.role == "owner" and body.role != "owner":
        owner_count = (
            db.query(Membership)
            .filter(Membership.workspace_id == auth.workspace_id, Membership.role == "owner")
            .count()
        )
        if owner_count <= 1:
            raise AppError(400, "last_owner", "Cannot demote the last workspace owner.")

    mem.role = body.role
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "member.role_updated", "membership", mem.id, {"role": body.role},
    )
    db.commit()
    return {"id": mem.id, "role": mem.role, "request_id": request_id_ctx.get("-")}


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    logs = (
        db.query(AuditLog)
        .filter(AuditLog.workspace_id == auth.workspace_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
    return {
        "items": [
            {
                "id": entry.id,
                "actor_email": entry.actor_email,
                "action": entry.action,
                "resource_type": entry.resource_type,
                "resource_id": entry.resource_id,
                "details": entry.details,
                "created_at": entry.created_at.isoformat(),
            }
            for entry in logs
        ],
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/providers")
def list_providers(
    auth: AuthContext = Depends(require_permission("providers:read")),
    db: Session = Depends(get_db),
):
    creds = (
        db.query(ProviderCredential)
        .filter(ProviderCredential.workspace_id == auth.workspace_id)
        .order_by(ProviderCredential.is_default.desc(), ProviderCredential.created_at.desc())
        .all()
    )
    return {
        "items": [
            {
                "id": c.id,
                "name": c.name,
                "provider_type": c.provider_type,
                "base_url": c.base_url,
                "default_model": c.default_model,
                "key_hint": c.key_hint,
                "is_default": c.is_default,
                "is_enabled": c.is_enabled,
                "created_at": c.created_at.isoformat(),
            }
            for c in creds
        ],
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/providers", status_code=201)
def create_provider_credential(
    body: CreateProviderCredentialRequest,
    auth: AuthContext = Depends(require_permission("providers:write")),
    db: Session = Depends(get_db),
):
    validated_url = validate_external_url(body.base_url) if body.base_url else None
    if body.provider_type == "openai_compatible" and not validated_url:
        raise AppError(400, "missing_base_url", "Custom OpenAI-compatible providers require a valid base_url.")

    if body.is_default:
        db.query(ProviderCredential).filter(ProviderCredential.workspace_id == auth.workspace_id).update({"is_default": False})

    raw_key = body.api_key.strip()
    hint = f"...{raw_key[-4:]}" if len(raw_key) >= 4 else "****"
    cred = ProviderCredential(
        workspace_id=auth.workspace_id,
        name=body.name.strip(),
        provider_type=body.provider_type,
        base_url=validated_url,
        default_model=body.default_model.strip(),
        encrypted_api_key=encrypt_secret(raw_key),
        key_hint=hint,
        is_default=body.is_default,
        is_enabled=True,
        created_by_user_id=auth.user_id,
    )
    db.add(cred)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "provider.created", "provider_credential", cred.id,
        {"provider_type": cred.provider_type, "name": cred.name},
    )
    db.commit()
    db.refresh(cred)
    return {
        "provider": {
            "id": cred.id,
            "name": cred.name,
            "provider_type": cred.provider_type,
            "base_url": cred.base_url,
            "default_model": cred.default_model,
            "key_hint": cred.key_hint,
            "is_default": cred.is_default,
            "is_enabled": cred.is_enabled,
        },
        "request_id": request_id_ctx.get("-"),
    }


@router.patch("/providers/{provider_id}")
def update_provider_credential(
    provider_id: str,
    body: UpdateProviderCredentialRequest,
    auth: AuthContext = Depends(require_permission("providers:write")),
    db: Session = Depends(get_db),
):
    cred = (
        db.query(ProviderCredential)
        .filter(ProviderCredential.id == provider_id, ProviderCredential.workspace_id == auth.workspace_id)
        .first()
    )
    if not cred:
        raise AppError(404, "provider_not_found", "Provider credential not found.")
    if body.is_default is True:
        db.query(ProviderCredential).filter(ProviderCredential.workspace_id == auth.workspace_id).update({"is_default": False})
    if body.name is not None:
        cred.name = body.name.strip()
    if body.default_model is not None:
        cred.default_model = body.default_model.strip()
    if body.is_default is not None:
        cred.is_default = body.is_default
    if body.is_enabled is not None:
        cred.is_enabled = body.is_enabled
    if body.api_key is not None:
        raw_key = body.api_key.strip()
        cred.encrypted_api_key = encrypt_secret(raw_key)
        cred.key_hint = f"...{raw_key[-4:]}" if len(raw_key) >= 4 else "****"

    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "provider.updated", "provider_credential", cred.id,
    )
    db.commit()
    return {"id": cred.id, "is_default": cred.is_default, "is_enabled": cred.is_enabled, "request_id": request_id_ctx.get("-")}


@router.delete("/providers/{provider_id}")
def delete_provider_credential(
    provider_id: str,
    auth: AuthContext = Depends(require_permission("providers:write")),
    db: Session = Depends(get_db),
):
    cred = (
        db.query(ProviderCredential)
        .filter(ProviderCredential.id == provider_id, ProviderCredential.workspace_id == auth.workspace_id)
        .first()
    )
    if not cred:
        raise AppError(404, "provider_not_found", "Provider credential not found.")
    db.delete(cred)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "provider.deleted", "provider_credential", provider_id,
    )
    db.commit()
    return {"deleted": True, "id": provider_id, "request_id": request_id_ctx.get("-")}


@router.post("/workspace/retention/run")
def run_retention_cleanup(
    auth: AuthContext = Depends(require_permission("workspace:write")),
    db: Session = Depends(get_db),
):
    ws = db.query(Workspace).filter(Workspace.id == auth.workspace_id).first()
    if not ws:
        raise AppError(404, "workspace_not_found", "Workspace not found.")

    cutoff = datetime.now(timezone.utc) - timedelta(days=ws.retention_days)
    deleted_events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.workspace_id == ws.id, SecurityEvent.created_at < cutoff)
        .delete(synchronize_session=False)
    )
    now = datetime.now(timezone.utc)
    deleted_tokens = (
        db.query(RefreshToken)
        .filter(RefreshToken.workspace_id == ws.id, RefreshToken.expires_at < now)
        .delete(synchronize_session=False)
    )
    record_audit(
        db, ws.id, auth.user_id, auth.user_email or "api_key",
        "workspace.retention_executed", "workspace", ws.id,
        {"retention_days": ws.retention_days, "deleted_events": deleted_events, "deleted_tokens": deleted_tokens},
    )
    db.commit()
    return {
        "deleted_events": deleted_events,
        "deleted_expired_tokens": deleted_tokens,
        "retention_days": ws.retention_days,
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/workspace/backup")
def export_workspace_backup(
    auth: AuthContext = Depends(require_permission("workspace:write")),
    db: Session = Depends(get_db),
):
    """Export a secret-free JSON backup snapshot for the authenticated workspace.

    Excludes password hashes, API key hashes/secrets, encrypted provider API keys,
    OTPs, refresh tokens, and raw unredacted sensitive payloads.
    """
    ws = db.query(Workspace).filter(Workspace.id == auth.workspace_id).first()
    if not ws:
        raise AppError(404, "workspace_not_found", "Workspace not found.")

    policies = (
        db.query(Policy)
        .filter(Policy.workspace_id == ws.id)
        .order_by(Policy.created_at.asc())
        .all()
    )
    policy_ids = [p.id for p in policies]
    versions_by_policy: dict[str, list[dict]] = {}
    if policy_ids:
        versions = (
            db.query(PolicyVersion)
            .options(selectinload(PolicyVersion.rules))
            .filter(PolicyVersion.policy_id.in_(policy_ids))
            .order_by(PolicyVersion.version_number.asc())
            .all()
        )
        for v in versions:
            versions_by_policy.setdefault(v.policy_id, []).append({
                "id": v.id,
                "version_number": v.version_number,
                "enforcement_mode": v.enforcement_mode,
                "fail_mode": v.fail_mode,
                "block_threshold": v.block_threshold,
                "review_threshold": v.review_threshold,
                "sanitize_threshold": v.sanitize_threshold,
                "change_summary": v.change_summary,
                "created_at": v.created_at.isoformat(),
                "rules": [
                    {
                        "rule_key": r.rule_key,
                        "name": r.name,
                        "category": r.category,
                        "is_enabled": r.is_enabled,
                        "priority": r.priority,
                        "severity": r.severity,
                        "action": r.action,
                        "threshold": r.threshold,
                        "config": r.config,
                    }
                    for r in v.rules
                ],
            })

    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.workspace_id == ws.id)
        .order_by(SecurityEvent.created_at.desc())
        .limit(500)
        .all()
    )
    runs = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.workspace_id == ws.id)
        .order_by(BenchmarkRun.created_at.desc())
        .limit(100)
        .all()
    )
    api_keys = db.query(ApiKey).filter(ApiKey.workspace_id == ws.id).all()
    providers = db.query(ProviderCredential).filter(ProviderCredential.workspace_id == ws.id).all()

    exported_at = datetime.now(timezone.utc).isoformat()
    record_audit(
        db, ws.id, auth.user_id, auth.user_email or "api_key",
        "workspace.backup_exported", "workspace", ws.id,
        {"policy_count": len(policies), "event_count": len(events), "benchmark_run_count": len(runs)},
    )
    db.commit()

    return {
        "schema_version": "1.0",
        "exported_at": exported_at,
        "engine_version": ENGINE_VERSION,
        "workspace": {
            "id": ws.id,
            "name": ws.name,
            "slug": ws.slug,
            "fail_mode": ws.fail_mode,
            "raw_capture_enabled": ws.raw_capture_enabled,
            "retention_days": ws.retention_days,
            "notification_email": ws.notification_email,
            "alert_on_block": ws.alert_on_block,
        },
        "policies": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "is_default": p.is_default,
                "is_enabled": p.is_enabled,
                "active_version_id": p.active_version_id,
                "versions": versions_by_policy.get(p.id, []),
            }
            for p in policies
        ],
        "events_summary": [
            {
                "id": e.id,
                "request_id": e.request_id,
                "direction": e.direction,
                "decision": e.decision,
                "primary_category": e.primary_category,
                "severity": e.severity,
                "overall_risk_score": e.overall_risk_score,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ],
        "benchmark_runs": [
            {
                "id": r.id,
                "status": r.status,
                "engine_version": r.engine_version,
                "total_cases": r.total_cases,
                "precision": r.precision,
                "recall": r.recall,
                "f1": r.f1,
                "decision_accuracy": r.decision_accuracy,
                "created_at": r.created_at.isoformat(),
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            }
            for r in runs
        ],
        "api_keys_metadata": [
            {
                "id": k.id,
                "name": k.name,
                "key_prefix": k.key_prefix,
                "scopes": k.scopes,
                "expires_at": k.expires_at.isoformat() if k.expires_at else None,
                "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
                "created_at": k.created_at.isoformat(),
            }
            for k in api_keys
        ],
        "providers_metadata": [
            {
                "id": pr.id,
                "name": pr.name,
                "provider_type": pr.provider_type,
                "base_url": pr.base_url,
                "default_model": pr.default_model,
                "key_hint": pr.key_hint,
                "is_default": pr.is_default,
                "is_enabled": pr.is_enabled,
            }
            for pr in providers
        ],
        "request_id": request_id_ctx.get("-"),
    }
