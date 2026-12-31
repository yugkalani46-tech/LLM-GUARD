from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session, selectinload

from core.database import get_db
from core.errors import AppError
from core.logging import request_id_ctx
from core.security import AuthContext, require_permission
from models.entities import Policy, PolicyRule, PolicyVersion
from schemas.api import (
    CreatePolicyRequest,
    CreatePolicyVersionRequest,
    RollbackPolicyRequest,
    UpdatePolicyRequest,
)
from services.policy_service import DEFAULT_RULES_SPEC, compute_version_diff, record_audit

router = APIRouter(prefix="/policies", tags=["Security Policies"])


def _serialize_version(v: PolicyVersion) -> dict:
    return {
        "id": v.id,
        "policy_id": v.policy_id,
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
                "id": r.id,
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
    }


def _serialize_policy(p: Policy, active_version: Optional[PolicyVersion] = None) -> dict:
    return {
        "id": p.id,
        "workspace_id": p.workspace_id,
        "name": p.name,
        "description": p.description,
        "is_default": p.is_default,
        "is_enabled": p.is_enabled,
        "active_version_id": p.active_version_id,
        "created_at": p.created_at.isoformat(),
        "updated_at": p.updated_at.isoformat(),
        "active_version": _serialize_version(active_version) if active_version else None,
    }


@router.get("")
def list_policies(
    auth: AuthContext = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
):
    policies = (
        db.query(Policy)
        .filter(Policy.workspace_id == auth.workspace_id)
        .order_by(Policy.is_default.desc(), Policy.created_at.asc())
        .all()
    )
    av_ids = [p.active_version_id for p in policies if p.active_version_id]
    av_map = (
        {
            v.id: v
            for v in db.query(PolicyVersion)
            .options(selectinload(PolicyVersion.rules))
            .filter(PolicyVersion.id.in_(av_ids))
            .all()
        }
        if av_ids
        else {}
    )
    items = [_serialize_policy(p, av_map.get(p.active_version_id) if p.active_version_id else None) for p in policies]
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.post("", status_code=201)
def create_policy(
    body: CreatePolicyRequest,
    auth: AuthContext = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
):
    if body.is_default:
        db.query(Policy).filter(Policy.workspace_id == auth.workspace_id).update({"is_default": False})

    pol = Policy(
        workspace_id=auth.workspace_id,
        name=body.name.strip(),
        description=body.description.strip(),
        is_default=body.is_default,
        is_enabled=True,
    )
    db.add(pol)
    db.flush()

    pv = PolicyVersion(
        policy_id=pol.id,
        version_number=1,
        enforcement_mode=body.enforcement_mode,
        fail_mode=body.fail_mode,
        block_threshold=body.block_threshold,
        review_threshold=body.review_threshold,
        sanitize_threshold=body.sanitize_threshold,
        change_summary="Initial version",
        created_by_user_id=auth.user_id,
    )
    db.add(pv)
    db.flush()

    if body.rules:
        for r in body.rules:
            db.add(PolicyRule(policy_version_id=pv.id, **r.model_dump()))
    else:
        for key, name, cat, prio, sev, action, thresh in DEFAULT_RULES_SPEC:
            db.add(
                PolicyRule(
                    policy_version_id=pv.id,
                    rule_key=key,
                    name=name,
                    category=cat,
                    is_enabled=True,
                    priority=prio,
                    severity=sev,
                    action=action,
                    threshold=thresh,
                    config={},
                )
            )

    pol.active_version_id = pv.id
    record_audit(db, auth.workspace_id, auth.user_id, auth.user_email or "api_key", "policy.created", "policy", pol.id, {"name": pol.name})
    db.commit()
    db.refresh(pol)
    db.refresh(pv)
    return {"policy": _serialize_policy(pol, pv), "request_id": request_id_ctx.get("-")}


@router.get("/{policy_id}")
def get_policy(
    policy_id: str,
    auth: AuthContext = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
):
    pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == auth.workspace_id).first()
    if not pol:
        raise AppError(404, "policy_not_found", "Policy not found.")
    av = (
        db.query(PolicyVersion)
        .options(selectinload(PolicyVersion.rules))
        .filter(PolicyVersion.id == pol.active_version_id)
        .first()
        if pol.active_version_id
        else None
    )
    return {"policy": _serialize_policy(pol, av), "request_id": request_id_ctx.get("-")}


@router.patch("/{policy_id}")
def update_policy(
    policy_id: str,
    body: UpdatePolicyRequest,
    auth: AuthContext = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
):
    pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == auth.workspace_id).first()
    if not pol:
        raise AppError(404, "policy_not_found", "Policy not found.")
    if body.is_default is True:
        db.query(Policy).filter(Policy.workspace_id == auth.workspace_id).update({"is_default": False})
    if body.name is not None:
        pol.name = body.name.strip()
    if body.description is not None:
        pol.description = body.description.strip()
    if body.is_enabled is not None:
        pol.is_enabled = body.is_enabled
    if body.is_default is not None:
        pol.is_default = body.is_default

    record_audit(db, auth.workspace_id, auth.user_id, auth.user_email or "api_key", "policy.updated", "policy", pol.id)
    db.commit()
    av = db.query(PolicyVersion).filter(PolicyVersion.id == pol.active_version_id).first() if pol.active_version_id else None
    return {"policy": _serialize_policy(pol, av), "request_id": request_id_ctx.get("-")}


@router.get("/{policy_id}/versions")
def list_policy_versions(
    policy_id: str,
    auth: AuthContext = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
):
    pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == auth.workspace_id).first()
    if not pol:
        raise AppError(404, "policy_not_found", "Policy not found.")
    versions = (
        db.query(PolicyVersion)
        .options(selectinload(PolicyVersion.rules))
        .filter(PolicyVersion.policy_id == pol.id)
        .order_by(PolicyVersion.version_number.desc())
        .all()
    )
    return {
        "policy_id": pol.id,
        "active_version_id": pol.active_version_id,
        "items": [_serialize_version(v) for v in versions],
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/{policy_id}/versions", status_code=201)
def create_policy_version(
    policy_id: str,
    body: CreatePolicyVersionRequest,
    auth: AuthContext = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
):
    pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == auth.workspace_id).first()
    if not pol:
        raise AppError(404, "policy_not_found", "Policy not found.")
    latest = (
        db.query(PolicyVersion)
        .filter(PolicyVersion.policy_id == pol.id)
        .order_by(PolicyVersion.version_number.desc())
        .first()
    )
    next_num = (latest.version_number + 1) if latest else 1
    pv = PolicyVersion(
        policy_id=pol.id,
        version_number=next_num,
        enforcement_mode=body.enforcement_mode,
        fail_mode=body.fail_mode,
        block_threshold=body.block_threshold,
        review_threshold=body.review_threshold,
        sanitize_threshold=body.sanitize_threshold,
        change_summary=body.change_summary,
        created_by_user_id=auth.user_id,
    )
    db.add(pv)
    db.flush()
    for r in body.rules:
        db.add(PolicyRule(policy_version_id=pv.id, **r.model_dump()))
    pol.active_version_id = pv.id
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "policy.version_created", "policy_version", pv.id,
        {"policy_id": pol.id, "version_number": next_num},
    )
    db.commit()
    db.refresh(pv)
    return {"version": _serialize_version(pv), "request_id": request_id_ctx.get("-")}


@router.get("/{policy_id}/diff")
def diff_policy_versions(
    policy_id: str,
    from_version_id: str = Query(...),
    to_version_id: str = Query(...),
    auth: AuthContext = Depends(require_permission("policies:read")),
    db: Session = Depends(get_db),
):
    pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == auth.workspace_id).first()
    if not pol:
        raise AppError(404, "policy_not_found", "Policy not found.")
    v1 = (
        db.query(PolicyVersion)
        .options(selectinload(PolicyVersion.rules))
        .filter(PolicyVersion.id == from_version_id, PolicyVersion.policy_id == pol.id)
        .first()
    )
    v2 = (
        db.query(PolicyVersion)
        .options(selectinload(PolicyVersion.rules))
        .filter(PolicyVersion.id == to_version_id, PolicyVersion.policy_id == pol.id)
        .first()
    )
    if not v1 or not v2:
        raise AppError(404, "policy_version_not_found", "One or both policy versions not found.")
    return {"diff": compute_version_diff(v1, v2), "request_id": request_id_ctx.get("-")}


@router.post("/{policy_id}/rollback")
def rollback_policy(
    policy_id: str,
    body: RollbackPolicyRequest,
    auth: AuthContext = Depends(require_permission("policies:write")),
    db: Session = Depends(get_db),
):
    pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == auth.workspace_id).first()
    if not pol:
        raise AppError(404, "policy_not_found", "Policy not found.")
    target = db.query(PolicyVersion).filter(PolicyVersion.id == body.target_version_id, PolicyVersion.policy_id == pol.id).first()
    if not target:
        raise AppError(404, "policy_version_not_found", "Target policy version not found.")
    pol.active_version_id = target.id
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "policy.rollback", "policy", pol.id,
        {"target_version_id": target.id, "version_number": target.version_number},
    )
    db.commit()
    return {"policy": _serialize_policy(pol, target), "request_id": request_id_ctx.get("-")}
