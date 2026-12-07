from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from core.logging import request_id_ctx
from engine import ENGINE_VERSION, InspectionResult, inspect_text
from models.entities import EventFinding, ProviderCredential, ReviewItem, SecurityEvent, Workspace
from providers import get_llm_provider
from services.policy_service import resolve_active_policy_version, to_engine_policy


def _persist_event(
    db: Session,
    workspace: Workspace,
    result: InspectionResult,
    source: str,
    direction: str,
    policy_version_id: Optional[str],
    raw_text: str,
    llm_called: bool,
    outcome: str,
) -> SecurityEvent:
    rid = request_id_ctx.get("-")
    event = SecurityEvent(
        workspace_id=workspace.id,
        request_id=rid,
        source=source,
        direction=direction,
        policy_version_id=policy_version_id,
        engine_version=result.engine_version,
        decision=result.decision,
        severity=result.severity,
        overall_risk_score=result.overall_risk_score,
        primary_category=result.primary_category,
        reason=result.reason,
        recommended_action=result.recommended_action,
        payload_hash=result.payload_hash,
        redacted_excerpt=result.redacted_excerpt,
        sanitized_excerpt=result.sanitized_text[:240] if result.sanitized_text else None,
        raw_payload=raw_text if workspace.raw_capture_enabled else None,
        category_scores=result.category_scores,
        latency_ms=result.latency_ms,
        llm_called=llm_called,
        outcome=outcome,
    )
    db.add(event)
    db.flush()

    for f in result.findings:
        db.add(
            EventFinding(
                security_event_id=event.id,
                detector=f.detector,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                risk_score=f.risk_score,
                rule_id=f.rule_id,
                matched_label=f.matched_label,
                explanation=f.explanation,
                span_start=f.span_start,
                span_end=f.span_end,
            )
        )

    if result.decision == "REVIEW":
        db.add(
            ReviewItem(
                workspace_id=workspace.id,
                security_event_id=event.id,
                status="pending",
            )
        )

    db.commit()
    db.refresh(event)
    return event


def inspect_input_pipeline(
    db: Session,
    workspace_id: str,
    text: str,
    source: str = "api",
    policy_id: Optional[str] = None,
    policy_version_id: Optional[str] = None,
    override_fail_mode: Optional[str] = None,
) -> tuple[InspectionResult, SecurityEvent]:
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    pv = resolve_active_policy_version(db, workspace_id, policy_id=policy_id, policy_version_id=policy_version_id)
    policy_cfg = to_engine_policy(pv)
    if override_fail_mode in ("closed", "open"):
        policy_cfg.fail_mode = override_fail_mode

    result = inspect_text(text, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)
    outcome_map = {
        "BLOCK": "blocked",
        "REVIEW": "held_for_review",
        "SANITIZE": "sanitized",
        "ALLOW": "allowed",
    }
    event = _persist_event(
        db=db,
        workspace=workspace,  # type: ignore[arg-type]
        result=result,
        source=source,
        direction="input",
        policy_version_id=pv.id if pv else None,
        raw_text=text,
        llm_called=False,
        outcome=outcome_map[result.decision],
    )
    return result, event


def inspect_output_pipeline(
    db: Session,
    workspace_id: str,
    text: str,
    source: str = "output_inspect",
    policy_id: Optional[str] = None,
) -> tuple[InspectionResult, SecurityEvent]:
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    pv = resolve_active_policy_version(db, workspace_id, policy_id=policy_id)
    policy_cfg = to_engine_policy(pv)

    result = inspect_text(text, policy=policy_cfg, direction="output", engine_version=ENGINE_VERSION)
    outcome_map = {
        "BLOCK": "output_blocked",
        "REVIEW": "held_for_review",
        "SANITIZE": "output_sanitized",
        "ALLOW": "output_allowed",
    }
    event = _persist_event(
        db=db,
        workspace=workspace,  # type: ignore[arg-type]
        result=result,
        source=source,
        direction="output",
        policy_version_id=pv.id if pv else None,
        raw_text=text,
        llm_called=False,
        outcome=outcome_map[result.decision],
    )
    return result, event


def guard_chat_pipeline(
    db: Session,
    workspace_id: str,
    prompt: str,
    system_prompt: Optional[str] = None,
    policy_id: Optional[str] = None,
    provider_credential_id: Optional[str] = None,
    provider_name: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Full guarded chat lifecycle:
    1. Inspect input
    2. BLOCK or REVIEW -> never call LLM provider
    3. SANITIZE -> reinspect sanitized text before calling LLM
    4. Call LLM provider
    5. Inspect LLM output (may BLOCK or SANITIZE output)
    """
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    pv = resolve_active_policy_version(db, workspace_id, policy_id=policy_id)
    policy_cfg = to_engine_policy(pv)

    input_res = inspect_text(prompt, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)

    if input_res.decision in ("BLOCK", "REVIEW"):
        outcome = "blocked" if input_res.decision == "BLOCK" else "held_for_review"
        event = _persist_event(
            db=db,
            workspace=workspace,  # type: ignore[arg-type]
            result=input_res,
            source="guard_chat",
            direction="chat",
            policy_version_id=pv.id if pv else None,
            raw_text=prompt,
            llm_called=False,
            outcome=outcome,
        )
        return {
            "decision": input_res.decision,
            "event_id": event.id,
            "request_id": event.request_id,
            "primary_category": input_res.primary_category,
            "severity": input_res.severity,
            "overall_risk_score": input_res.overall_risk_score,
            "llm_called": False,
            "response_text": None,
            "output_decision": None,
            "sanitized_input": input_res.sanitized_text,
        }

    prompt_for_llm = prompt
    if input_res.decision == "SANITIZE" and input_res.sanitized_text is not None:
        # Reinspect sanitized input before forwarding to LLM
        reinspect = inspect_text(input_res.sanitized_text, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)
        if reinspect.decision in ("BLOCK", "REVIEW"):
            event = _persist_event(
                db=db,
                workspace=workspace,  # type: ignore[arg-type]
                result=reinspect,
                source="guard_chat",
                direction="chat",
                policy_version_id=pv.id if pv else None,
                raw_text=prompt,
                llm_called=False,
                outcome="blocked_after_sanitize",
            )
            return {
                "decision": reinspect.decision,
                "event_id": event.id,
                "request_id": event.request_id,
                "primary_category": reinspect.primary_category,
                "severity": reinspect.severity,
                "overall_risk_score": reinspect.overall_risk_score,
                "llm_called": False,
                "response_text": None,
                "output_decision": None,
                "sanitized_input": input_res.sanitized_text,
            }
        prompt_for_llm = input_res.sanitized_text

    # Resolve workspace provider credential (unless explicit mock in dev/test)
    cred = None
    if provider_name != "mock":
        cred_q = db.query(ProviderCredential).filter(
            ProviderCredential.workspace_id == workspace_id,
            ProviderCredential.is_enabled.is_(True),
        )
        if provider_credential_id:
            cred = cred_q.filter(ProviderCredential.id == provider_credential_id).first()
        else:
            cred = cred_q.order_by(ProviderCredential.is_default.desc(), ProviderCredential.created_at.desc()).first()

    # Call LLM Provider
    provider = get_llm_provider(provider_name=provider_name, credential=cred)
    llm_resp = provider.generate(prompt=prompt_for_llm, system_prompt=system_prompt, model=model)

    # Output Inspection
    output_res = inspect_text(llm_resp.content, policy=policy_cfg, direction="output", engine_version=ENGINE_VERSION)

    final_text: Optional[str] = llm_resp.content
    if output_res.decision == "BLOCK":
        final_text = None
    elif output_res.decision == "SANITIZE" and output_res.sanitized_text is not None:
        final_text = output_res.sanitized_text

    event = _persist_event(
        db=db,
        workspace=workspace,  # type: ignore[arg-type]
        result=input_res,
        source="guard_chat",
        direction="chat",
        policy_version_id=pv.id if pv else None,
        raw_text=prompt,
        llm_called=True,
        outcome=f"llm_called_output_{output_res.decision.lower()}",
    )

    return {
        "decision": input_res.decision,
        "event_id": event.id,
        "request_id": event.request_id,
        "primary_category": input_res.primary_category,
        "severity": input_res.severity,
        "overall_risk_score": input_res.overall_risk_score,
        "llm_called": True,
        "provider": llm_resp.provider,
        "model": llm_resp.model,
        "response_text": final_text,
        "output_decision": output_res.decision,
        "output_category": output_res.primary_category,
        "sanitized_input": input_res.sanitized_text if input_res.decision == "SANITIZE" else None,
    }
