import time
import uuid
from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from core.database import get_db
from core.logging import request_id_ctx
from core.security import AuthContext, require_permission
from engine import ENGINE_VERSION, get_model_metadata
from schemas.api import (
    GuardChatRequest,
    InspectRequest,
    OpenAIChatCompletionsRequest,
    PlaygroundAnalyzeRequest,
)
from services.firewall_service import (
    guard_chat_pipeline,
    inspect_input_pipeline,
    inspect_output_pipeline,
)

router = APIRouter(tags=["Firewall Inspection"])


@router.get("/engine/status")
def engine_status_endpoint():
    """Public engine metadata exposing active security layers and ML model metrics."""
    ml = get_model_metadata()
    return {
        "engine_version": ENGINE_VERSION,
        "status": "operational",
        "layers": [
            "unicode_nfkc_and_obfuscation_normalizer",
            "multi_encoding_decoder_base64_hex_url_rot13_leet_homoglyph_spaced",
            "deterministic_policy_and_regex_detectors",
            "pii_luhn_and_secret_entropy_redactor",
            "semantic_intent_classifier",
            "dual_head_ml_threat_classifier",
            "output_leakage_and_safety_guard",
        ],
        "ml_model": ml,
        "request_id": request_id_ctx.get("-"),
    }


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


@router.post("/chat/completions")
def openai_chat_completions_proxy(
    body: OpenAIChatCompletionsRequest,
    response: Response,
    auth: AuthContext = Depends(require_permission("inspect:run")),
    db: Session = Depends(get_db),
):
    """
    OpenAI-compatible drop-in proxy endpoint.
    Any app using the OpenAI SDK, LangChain, LlamaIndex, or Vercel AI SDK can set
    base_url to '<llm-guard-host>/v1' to protect both prompts and responses.
    """
    system_parts = [m.content for m in body.messages if m.role == "system"]
    user_parts = [m.content for m in body.messages if m.role == "user"]
    combined_prompt = "\n\n".join(user_parts) if user_parts else body.messages[-1].content
    system_prompt = "\n\n".join(system_parts) if system_parts else None

    if len(combined_prompt) > 65536:
        from core.errors import AppError
        raise AppError(
            413,
            "payload_too_large",
            "Combined conversation content exceeds the 65,536-character inspection limit.",
        )

    outcome = guard_chat_pipeline(
        db=db,
        workspace_id=auth.workspace_id,
        prompt=combined_prompt,
        system_prompt=system_prompt,
        policy_id=body.policy_id,
        provider_credential_id=body.provider_credential_id,
        provider_name=body.provider,
        model=body.model,
    )

    decision = outcome["decision"]
    response.headers["X-LLM-Guard-Decision"] = decision
    response.headers["X-LLM-Guard-Category"] = str(outcome.get("primary_category", "benign"))
    response.headers["X-LLM-Guard-Risk-Score"] = str(outcome.get("overall_risk_score", 0))

    if decision in ("BLOCK", "REVIEW"):
        if body.block_status_mode == "http_403":
            response.status_code = 403 if decision == "BLOCK" else 202
        elif decision == "REVIEW":
            response.status_code = 202
        content = (
            f"Request blocked by LLM Guard security firewall (category: {outcome.get('primary_category')})."
            if decision == "BLOCK"
            else "Request held for analyst safety review by LLM Guard."
        )
        finish_reason = "content_filter"
    else:
        content = outcome.get("response_text") or "Response blocked by LLM Guard output safety check."
        finish_reason = "content_filter" if outcome.get("output_decision") == "BLOCK" else "stop"

    return {
        "id": f"chatcmpl-lg-{uuid.uuid4().hex[:16]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": outcome.get("model") or body.model or "llm-guard-proxy",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": finish_reason,
            }
        ],
        "llm_guard": {
            "decision": decision,
            "event_id": outcome.get("event_id"),
            "request_id": outcome.get("request_id"),
            "primary_category": outcome.get("primary_category"),
            "severity": outcome.get("severity"),
            "overall_risk_score": outcome.get("overall_risk_score"),
            "llm_called": outcome.get("llm_called", False),
            "output_decision": outcome.get("output_decision"),
            "engine_version": ENGINE_VERSION,
        },
    }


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
        "ml_threat_probability": result.ml_threat_probability,
        "ml_predicted_class": result.ml_predicted_class,
        "ml_model_version": result.ml_model_version,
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
