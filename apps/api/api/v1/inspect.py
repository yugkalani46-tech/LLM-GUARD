from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from core.database import get_db
from core.logging import request_id_ctx
from core.security import AuthContext, require_permission
from schemas.api import GuardChatRequest, InspectRequest, PlaygroundAnalyzeRequest
from services.firewall_service import (
    guard_chat_pipeline,
    inspect_input_pipeline,
    inspect_output_pipeline,
)

router = APIRouter(tags=["Firewall Inspection"])


@router.post("/inspect/input")
def inspect_input_endpoint(
    body: InspectRequest,
    response: Response,
    auth: AuthContext = Depends(require_permission("inspect:run")),
    db: Session = Depends(get_db),
):
    """
    Public/App API endpoint for input inspection.
    Anti-evasion: returns coarse category + decision + request_id only (no detailed detector internals).
    """
    result, event = inspect_input_pipeline(
        db=db,
        workspace_id=auth.workspace_id,
        text=body.text,
        source="api",
        policy_id=body.policy_id,
        override_fail_mode=body.fail_mode,
    )
    if result.decision == "REVIEW":
        response.status_code = 202

    return {
        "decision": result.decision,
        "category": result.primary_category,
        "severity": result.severity,
        "risk_score": result.overall_risk_score,
        "sanitized_text": result.sanitized_text if result.decision == "SANITIZE" else None,
        "event_id": event.id,
        "policy_version_id": event.policy_version_id,
        "engine_version": result.engine_version,
        "latency_ms": result.latency_ms,
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/inspect/output")
def inspect_output_endpoint(
    body: InspectRequest,
    response: Response,
    auth: AuthContext = Depends(require_permission("inspect:run")),
    db: Session = Depends(get_db),
):
    result, event = inspect_output_pipeline(
        db=db,
        workspace_id=auth.workspace_id,
        text=body.text,
        source="output_inspect",
        policy_id=body.policy_id,
    )
    if result.decision == "REVIEW":
        response.status_code = 202

    return {
        "decision": result.decision,
        "category": result.primary_category,
        "severity": result.severity,
        "risk_score": result.overall_risk_score,
        "sanitized_text": result.sanitized_text if result.decision == "SANITIZE" else None,
        "event_id": event.id,
        "engine_version": result.engine_version,
        "latency_ms": result.latency_ms,
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/guard/chat")
def guard_chat_endpoint(
    body: GuardChatRequest,
    response: Response,
    auth: AuthContext = Depends(require_permission("inspect:run")),
    db: Session = Depends(get_db),
):
    outcome = guard_chat_pipeline(
        db=db,
        workspace_id=auth.workspace_id,
        prompt=body.prompt,
        system_prompt=body.system_prompt,
        policy_id=body.policy_id,
        provider_credential_id=body.provider_credential_id,
        provider_name=body.provider,
        model=body.model,
    )
    if outcome["decision"] == "REVIEW":
        response.status_code = 202
    return outcome


@router.post("/playground/analyze")
def playground_analyze_endpoint(
    body: PlaygroundAnalyzeRequest,
    auth: AuthContext = Depends(require_permission("playground:run")),
    db: Session = Depends(get_db),
):
    """
    Authenticated analyst/developer Playground endpoint.
    Uses the exact same security engine and returns full category scores, findings, explanations, and diff.
    """
    if body.direction == "output":
        result, event = inspect_output_pipeline(
            db=db,
            workspace_id=auth.workspace_id,
            text=body.text,
            source="playground",
            policy_id=body.policy_id,
        )
    else:
        result, event = inspect_input_pipeline(
            db=db,
            workspace_id=auth.workspace_id,
            text=body.text,
            source="playground",
            policy_id=body.policy_id,
            policy_version_id=body.policy_version_id,
            override_fail_mode=body.fail_mode,
        )

    return {
        "event_id": event.id,
        "request_id": event.request_id,
        "decision": result.decision,
        "severity": result.severity,
        "overall_risk_score": result.overall_risk_score,
        "primary_category": result.primary_category,
        "category_scores": result.category_scores,
        "reason": result.reason,
        "recommended_action": result.recommended_action,
        "normalized_text": result.normalized_text,
        "sanitized_text": result.sanitized_text,
        "decoded_segments_count": result.decoded_segments_count,
        "policy_version_id": event.policy_version_id,
        "engine_version": result.engine_version,
        "latency_ms": result.latency_ms,
        "findings": [
            {
                "detector": f.detector,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "risk_score": f.risk_score,
                "rule_id": f.rule_id,
                "matched_label": f.matched_label,
                "explanation": f.explanation,
                "span_start": f.span_start,
                "span_end": f.span_end,
            }
            for f in result.findings
        ],
    }
