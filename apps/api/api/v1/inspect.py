import json
import time
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Response
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from core.database import get_db
from core.errors import AppError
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


def _extract_message_text(content: Any) -> Optional[str]:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            else:
                raise AppError(
                    422,
                    "unsupported_content_type",
                    "Only string and text content parts are supported.",
                )
        return "\n".join(parts)
    raise AppError(422, "unsupported_content_type", "Unsupported message content format.")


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


def _enforce_fail_mode_override(override_fail_mode: Optional[str], auth: AuthContext) -> Optional[str]:
    if override_fail_mode is None:
        return None
    if not auth.has_permission("policies:write"):
        raise AppError(
            403,
            "forbidden",
            "Overriding workspace fail_mode requires policies:write permission.",
        )
    return override_fail_mode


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
    fail_mode_override = _enforce_fail_mode_override(body.fail_mode, auth)
    result, event = inspect_input_pipeline(
        db=db,
        workspace_id=auth.workspace_id,
        text=body.text,
        source="api",
        policy_id=body.policy_id,
        override_fail_mode=fail_mode_override,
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
    fail_mode_override = _enforce_fail_mode_override(body.fail_mode, auth)
    result, event = inspect_output_pipeline(
        db=db,
        workspace_id=auth.workspace_id,
        text=body.text,
        source="output_inspect",
        policy_id=body.policy_id,
        override_fail_mode=fail_mode_override,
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
    auth: AuthContext = Depends(require_permission("inspect:run")),
    db: Session = Depends(get_db),
):
    """
    OpenAI-compatible drop-in proxy endpoint.
    Any app using the OpenAI SDK, LangChain, LlamaIndex, or Vercel AI SDK can set
    base_url to '<llm-guard-host>/v1' to protect both prompts and responses.
    """
    system_parts: List[str] = []
    inspectable_parts: List[str] = []
    normalized_messages: List[Dict[str, Any]] = []

    for m in body.messages:
        text = _extract_message_text(m.content) or ""
        msg_dict: Dict[str, Any] = {"role": m.role, "content": text if text or m.tool_calls is None else None}
        if m.name:
            msg_dict["name"] = m.name
        if m.tool_calls is not None:
            msg_dict["tool_calls"] = m.tool_calls
        if m.tool_call_id is not None:
            msg_dict["tool_call_id"] = m.tool_call_id
        normalized_messages.append(msg_dict)

        if m.role in ("system", "developer"):
            if text:
                system_parts.append(text)
        elif m.role in ("user", "tool"):
            if text:
                inspectable_parts.append(text)
        elif m.role == "assistant":
            if text:
                inspectable_parts.append(text)
            if m.tool_calls:
                inspectable_parts.append(json.dumps(m.tool_calls))

    # Inspect caller-supplied tool definitions, schemas, and tool_choice before forwarding to provider
    if body.tools is not None:
        for tool in body.tools:
            if not isinstance(tool, dict) or tool.get("type") != "function" or not isinstance(tool.get("function"), dict):
                raise AppError(
                    422,
                    "invalid_tool_schema",
                    "Each tool entry must have type='function' and a function schema object.",
                )
            fn_name = tool["function"].get("name")
            if not isinstance(fn_name, str) or not fn_name.strip():
                raise AppError(
                    422,
                    "invalid_tool_schema",
                    "Each tool function definition must include a non-empty string name.",
                )
        inspectable_parts.append(json.dumps(body.tools))

    if body.tool_choice is not None:
        inspectable_parts.append(json.dumps(body.tool_choice))

    if not inspectable_parts:
        fallback = _extract_message_text(body.messages[-1].content) or ""
        if not fallback.strip():
            raise AppError(422, "validation_error", "At least one non-empty message is required.")
        combined_prompt = fallback
    else:
        combined_prompt = "\n\n".join(inspectable_parts)

    system_prompt = "\n\n".join(system_parts) if system_parts else None

    if len(combined_prompt) > 65536:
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
        source="chat_completions",
        messages=normalized_messages,
        temperature=body.temperature,
        max_tokens=body.max_tokens,
        tools=body.tools,
        tool_choice=body.tool_choice,
    )

    decision = outcome["decision"]
    input_decision = outcome.get("input_decision", decision)
    output_decision = outcome.get("output_decision")
    headers = {
        "X-LLM-Guard-Decision": decision,
        "X-LLM-Guard-Input-Decision": str(input_decision),
        "X-LLM-Guard-Output-Decision": str(output_decision or "NONE"),
        "X-LLM-Guard-Category": str(outcome.get("primary_category", "benign")),
        "X-LLM-Guard-Risk-Score": str(outcome.get("overall_risk_score", 0)),
    }

    status_code = 200
    if decision == "REVIEW":
        status_code = 202
        if output_decision == "REVIEW":
            content = "Response held for analyst safety review by LLM Guard."
        else:
            content = "Request held for analyst safety review by LLM Guard."
        finish_reason = "content_filter"
        tool_calls = None
    elif decision == "BLOCK":
        if body.block_status_mode == "http_403":
            status_code = 403
        if output_decision == "BLOCK":
            content = (
                f"Response blocked by LLM Guard output safety check "
                f"(category: {outcome.get('output_category') or outcome.get('primary_category')})."
            )
        else:
            content = f"Request blocked by LLM Guard security firewall (category: {outcome.get('primary_category')})."
        finish_reason = "content_filter"
        tool_calls = None
    else:
        tool_calls = outcome.get("tool_calls")
        if outcome.get("response_text") is not None:
            content = outcome["response_text"]
        elif tool_calls:
            content = ""
        else:
            content = "Response blocked by LLM Guard output safety check."
        finish_reason = outcome.get("finish_reason", "stop")

    cmpl_id = f"chatcmpl-lg-{uuid.uuid4().hex[:16]}"
    created_ts = int(time.time())
    chosen_model = outcome.get("model") or body.model or "llm-guard-proxy"
    guard_meta = {
        "decision": decision,
        "input_decision": input_decision,
        "output_decision": output_decision,
        "event_id": outcome.get("event_id"),
        "input_event_id": outcome.get("input_event_id"),
        "output_event_id": outcome.get("output_event_id"),
        "request_id": outcome.get("request_id"),
        "primary_category": outcome.get("primary_category"),
        "severity": outcome.get("severity"),
        "overall_risk_score": outcome.get("overall_risk_score"),
        "llm_called": outcome.get("llm_called", False),
        "engine_version": ENGINE_VERSION,
    }

    if body.stream and status_code in (200, 202):
        def _sse_stream():
            stream_tool_calls = (
                [{"index": idx, **tc} for idx, tc in enumerate(tool_calls)]
                if tool_calls
                else None
            )
            first_chunk = {
                "id": cmpl_id,
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": chosen_model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "role": "assistant",
                            "content": content,
                            **({"tool_calls": stream_tool_calls} if stream_tool_calls else {}),
                        },
                        "finish_reason": None,
                    }
                ],
            }
            yield f"data: {json.dumps(first_chunk)}\n\n"
            final_chunk = {
                "id": cmpl_id,
                "object": "chat.completion.chunk",
                "created": created_ts,
                "model": chosen_model,
                "choices": [{"index": 0, "delta": {}, "finish_reason": finish_reason}],
                "llm_guard": guard_meta,
            }
            yield f"data: {json.dumps(final_chunk)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(
            _sse_stream(),
            status_code=status_code,
            media_type="text/event-stream",
            headers=headers,
        )

    message_obj: Dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls:
        message_obj["tool_calls"] = tool_calls

    prompt_tokens = outcome.get("prompt_tokens", 0)
    completion_tokens = outcome.get("completion_tokens", 0)
    total_tokens = outcome.get("tokens_used", prompt_tokens + completion_tokens)

    payload = {
        "id": cmpl_id,
        "object": "chat.completion",
        "created": created_ts,
        "model": chosen_model,
        "choices": [
            {
                "index": 0,
                "message": message_obj,
                "finish_reason": finish_reason,
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": total_tokens,
        },
        "llm_guard": guard_meta,
    }
    return JSONResponse(status_code=status_code, content=payload, headers=headers)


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
    fail_mode_override = _enforce_fail_mode_override(body.fail_mode, auth)
    if body.direction == "output":
        result, event = inspect_output_pipeline(
            db=db,
            workspace_id=auth.workspace_id,
            text=body.text,
            source="playground",
            policy_id=body.policy_id,
            override_fail_mode=fail_mode_override,
        )
    else:
        result, event = inspect_input_pipeline(
            db=db,
            workspace_id=auth.workspace_id,
            text=body.text,
            source="playground",
            policy_id=body.policy_id,
            policy_version_id=body.policy_version_id,
            override_fail_mode=fail_mode_override,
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
