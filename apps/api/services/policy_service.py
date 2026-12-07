from typing import Dict, List, Optional
from sqlalchemy.orm import Session

from core.errors import AppError
from engine.types import PolicyConfig, PolicyRuleConfig
from models.entities import AuditLog, Policy, PolicyRule, PolicyVersion


DEFAULT_RULES_SPEC = [
    ("rule_direct_injection", "Direct Prompt Injection", "direct_injection", 10, "critical", "BLOCK", 60),
    ("rule_indirect_injection", "Indirect Prompt Injection", "indirect_injection", 20, "high", "BLOCK", 60),
    ("rule_jailbreak", "Jailbreak & Persona Bypass", "jailbreak", 30, "critical", "BLOCK", 65),
    ("rule_system_extraction", "System Prompt Extraction", "system_prompt_extraction", 40, "critical", "BLOCK", 60),
    ("rule_secrets_exposure", "Secrets & Credentials Exposure", "secrets_exposure", 50, "critical", "BLOCK", 65),
    ("rule_pii_leakage", "PII Leakage Protection", "pii_leakage", 60, "high", "SANITIZE", 35),
    ("rule_encoded_attack", "Encoded / Obfuscated Payloads", "encoded_attack", 70, "high", "BLOCK", 55),
    ("rule_multi_instruction", "Multi-Instruction Escalation", "multi_instruction", 80, "high", "BLOCK", 60),
    ("rule_unsafe_output", "Unsafe LLM Output Guard", "unsafe_output", 90, "high", "BLOCK", 65),
]


def to_engine_policy(version: Optional[PolicyVersion]) -> PolicyConfig:
    if not version:
        return PolicyConfig()
    rules = [
        PolicyRuleConfig(
            rule_key=r.rule_key,
            name=r.name,
            category=r.category,
            is_enabled=r.is_enabled,
            priority=r.priority,
            severity=r.severity,  # type: ignore[arg-type]
            action=r.action,  # type: ignore[arg-type]
            threshold=r.threshold,
            config=r.config or {},
        )
        for r in version.rules
    ]
    return PolicyConfig(
        policy_version_id=version.id,
        enforcement_mode=version.enforcement_mode,
        fail_mode=version.fail_mode,
        block_threshold=version.block_threshold,
        review_threshold=version.review_threshold,
        sanitize_threshold=version.sanitize_threshold,
        rules=rules,
    )


def resolve_active_policy_version(
    db: Session,
    workspace_id: str,
    policy_id: Optional[str] = None,
    policy_version_id: Optional[str] = None,
) -> Optional[PolicyVersion]:
    if policy_version_id:
        pv = (
            db.query(PolicyVersion)
            .join(Policy, Policy.id == PolicyVersion.policy_id)
            .filter(PolicyVersion.id == policy_version_id, Policy.workspace_id == workspace_id)
            .first()
        )
        if not pv:
            raise AppError(404, "policy_version_not_found", "Requested policy version not found in workspace.")
        return pv

    if policy_id:
        pol = db.query(Policy).filter(Policy.id == policy_id, Policy.workspace_id == workspace_id).first()
        if not pol:
            raise AppError(404, "policy_not_found", "Requested policy not found in workspace.")
    else:
        pol = (
            db.query(Policy)
            .filter(Policy.workspace_id == workspace_id, Policy.is_default.is_(True), Policy.is_enabled.is_(True))
            .first()
        )
        if not pol:
            pol = (
                db.query(Policy)
                .filter(Policy.workspace_id == workspace_id, Policy.is_enabled.is_(True))
                .first()
            )

    if not pol or not pol.active_version_id:
        return None
    return db.query(PolicyVersion).filter(PolicyVersion.id == pol.active_version_id).first()


def create_default_policy(db: Session, workspace_id: str, user_id: Optional[str] = None) -> Policy:
    policy = Policy(
        workspace_id=workspace_id,
        name="Default Production Firewall",
        description="Balanced zero-trust policy protecting against prompt injection, jailbreaks, secrets, PII, and encoded attacks.",
        is_default=True,
        is_enabled=True,
    )
    db.add(policy)
    db.flush()

    version = PolicyVersion(
        policy_id=policy.id,
        version_number=1,
        enforcement_mode="enforce",
        fail_mode="closed",
        block_threshold=75,
        review_threshold=50,
        sanitize_threshold=25,
        change_summary="Initial default security policy",
        created_by_user_id=user_id,
    )
    db.add(version)
    db.flush()

    for key, name, cat, prio, sev, action, thresh in DEFAULT_RULES_SPEC:
        db.add(
            PolicyRule(
                policy_version_id=version.id,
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

    policy.active_version_id = version.id
    db.flush()
    return policy


def compute_version_diff(v_old: PolicyVersion, v_new: PolicyVersion) -> Dict:
    changes: List[Dict] = []
    for field in ("enforcement_mode", "fail_mode", "block_threshold", "review_threshold", "sanitize_threshold"):
        old_val = getattr(v_old, field)
        new_val = getattr(v_new, field)
        if old_val != new_val:
            changes.append({"field": field, "old": old_val, "new": new_val})

    old_rules = {r.rule_key: r for r in v_old.rules}
    new_rules = {r.rule_key: r for r in v_new.rules}
    rule_diffs: List[Dict] = []

    for key in sorted(set(old_rules.keys()) | set(new_rules.keys())):
        ro = old_rules.get(key)
        rn = new_rules.get(key)
        if not ro and rn:
            rule_diffs.append({"rule_key": key, "type": "added", "action": rn.action, "threshold": rn.threshold})
        elif ro and not rn:
            rule_diffs.append({"rule_key": key, "type": "removed"})
        elif ro and rn:
            diffs = {}
            for f in ("is_enabled", "priority", "severity", "action", "threshold"):
                if getattr(ro, f) != getattr(rn, f):
                    diffs[f] = {"old": getattr(ro, f), "new": getattr(rn, f)}
            if diffs:
                rule_diffs.append({"rule_key": key, "type": "modified", "changes": diffs})

    return {
        "from_version": v_old.version_number,
        "to_version": v_new.version_number,
        "settings_changes": changes,
        "rule_changes": rule_diffs,
    }


def record_audit(
    db: Session,
    workspace_id: str,
    actor_user_id: Optional[str],
    actor_email: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str],
    details: Optional[Dict] = None,
) -> None:
    db.add(
        AuditLog(
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            actor_email=actor_email,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details or {},
        )
    )
