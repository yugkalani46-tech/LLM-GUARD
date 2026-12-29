import json
import re
import time
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, Response
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from core.config import get_settings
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


_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_VALID_JSON_SCHEMA_TYPES = {"object", "array", "string", "number", "integer", "boolean", "null"}
_MAX_TOOLS_COUNT = 32
_MAX_TOOL_SCHEMA_BYTES = 16384
_MAX_TOTAL_TOOLS_BYTES = 32768
_MAX_TOOL_CHOICE_BYTES = 4096
_MAX_SCHEMA_DEPTH = 6
_MAX_SCHEMA_PROPERTIES = 50
_MAX_ENUM_VALUES = 100


def _validate_json_schema(
    schema: Any,
    *,
    depth: int,
    state: Dict[str, Any],
) -> None:
    if not isinstance(schema, dict):
        raise AppError(422, "invalid_tool_schema", "Tool parameter schema must be a JSON object.")
    if depth > _MAX_SCHEMA_DEPTH:
        raise AppError(
            422,
            "invalid_tool_schema",
            f"Tool parameter schema exceeds maximum nesting depth of {_MAX_SCHEMA_DEPTH}.",
        )
    obj_id = id(schema)
    active_ids = state["active_ids"]
    if obj_id in active_ids:
        raise AppError(422, "invalid_tool_schema", "Cyclic tool parameter schemas are not allowed.")
    active_ids.add(obj_id)
    try:
        schema_type = schema.get("type")
        if schema_type is not None:
            if isinstance(schema_type, str):
                if schema_type not in _VALID_JSON_SCHEMA_TYPES:
                    raise AppError(422, "invalid_tool_schema", f"Invalid JSON Schema type: {schema_type}.")
            elif isinstance(schema_type, list) and schema_type:
                if not all(isinstance(t, str) and t in _VALID_JSON_SCHEMA_TYPES for t in schema_type):
                    raise AppError(422, "invalid_tool_schema", "Invalid JSON Schema type union.")
            else:
                raise AppError(422, "invalid_tool_schema", "JSON Schema type must be a valid string or non-empty list.")

        description = schema.get("description")
        if description is not None and not isinstance(description, str):
            raise AppError(422, "invalid_tool_schema", "JSON Schema description must be a string.")

        properties = schema.get("properties")
        if properties is not None:
            if not isinstance(properties, dict):
                raise AppError(422, "invalid_tool_schema", "JSON Schema properties must be an object.")
            state["property_count"] += len(properties)
            if state["property_count"] > _MAX_SCHEMA_PROPERTIES:
                raise AppError(
                    422,
                    "invalid_tool_schema",
                    f"Tool parameter schema exceeds maximum property count of {_MAX_SCHEMA_PROPERTIES}.",
                )
            for prop_name, prop_schema in properties.items():
                if not isinstance(prop_name, str) or not prop_name.strip() or len(prop_name) > 128:
                    raise AppError(422, "invalid_tool_schema", "JSON Schema property names must be non-empty strings (<=128 chars).")
                _validate_json_schema(prop_schema, depth=depth + 1, state=state)

        required = schema.get("required")
        if required is not None:
            if not isinstance(required, list) or not all(isinstance(r, str) and r.strip() for r in required):
                raise AppError(422, "invalid_tool_schema", "JSON Schema required must be a list of non-empty strings.")
            if len(set(required)) != len(required):
                raise AppError(422, "invalid_tool_schema", "JSON Schema required must not contain duplicates.")

        enum_vals = schema.get("enum")
        if enum_vals is not None:
            if not isinstance(enum_vals, list) or not enum_vals or len(enum_vals) > _MAX_ENUM_VALUES:
                raise AppError(
                    422,
                    "invalid_tool_schema",
                    f"JSON Schema enum must be a non-empty list with at most {_MAX_ENUM_VALUES} entries.",
                )

        items = schema.get("items")
        if items is not None:
            if isinstance(items, dict):
                _validate_json_schema(items, depth=depth + 1, state=state)
            elif isinstance(items, list):
                for entry in items:
                    _validate_json_schema(entry, depth=depth + 1, state=state)
            else:
                raise AppError(422, "invalid_tool_schema", "JSON Schema items must be an object or array of objects.")

        additional = schema.get("additionalProperties")
        if additional is not None:
            if isinstance(additional, dict):
                _validate_json_schema(additional, depth=depth + 1, state=state)
            elif not isinstance(additional, bool):
                raise AppError(422, "invalid_tool_schema", "JSON Schema additionalProperties must be a boolean or object.")

        for combinator in ("anyOf", "oneOf", "allOf"):
            branches = schema.get(combinator)
            if branches is not None:
                if not isinstance(branches, list) or not branches:
                    raise AppError(422, "invalid_tool_schema", f"JSON Schema {combinator} must be a non-empty list.")
                for branch in branches:
                    _validate_json_schema(branch, depth=depth + 1, state=state)
    finally:
        active_ids.discard(obj_id)


def _validate_tool_definitions(tools: List[Dict[str, Any]]) -> str:
    if len(tools) > _MAX_TOOLS_COUNT:
        raise AppError(422, "invalid_tool_schema", f"At most {_MAX_TOOLS_COUNT} tool definitions are allowed.")
    try:
        serialized_all = json.dumps(tools)
    except (TypeError, ValueError) as exc:
        raise AppError(422, "invalid_tool_schema", "Tool definitions must be valid JSON.") from exc
    if len(serialized_all.encode("utf-8")) > _MAX_TOTAL_TOOLS_BYTES:
        raise AppError(
            422,
            "invalid_tool_schema",
            f"Total tool definitions exceed {_MAX_TOTAL_TOOLS_BYTES} bytes.",
        )

    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function" or not isinstance(tool.get("function"), dict):
            raise AppError(
                422,
                "invalid_tool_schema",
                "Each tool entry must have type='function' and a function schema object.",
            )
        try:
            serialized_one = json.dumps(tool)
        except (TypeError, ValueError) as exc:
            raise AppError(422, "invalid_tool_schema", "Tool definition must be valid JSON.") from exc
        if len(serialized_one.encode("utf-8")) > _MAX_TOOL_SCHEMA_BYTES:
            raise AppError(
                422,
                "invalid_tool_schema",
                f"Each tool definition must not exceed {_MAX_TOOL_SCHEMA_BYTES} bytes.",
            )
        fn = tool["function"]
        fn_name = fn.get("name")
        if not isinstance(fn_name, str) or not _TOOL_NAME_RE.match(fn_name):
            raise AppError(
                422,
                "invalid_tool_schema",
                "Tool function name must be 1-64 characters matching [A-Za-z0-9_-].",
            )
        fn_desc = fn.get("description")
        if fn_desc is not None and (not isinstance(fn_desc, str) or len(fn_desc) > 4096):
            raise AppError(422, "invalid_tool_schema", "Tool function description must be a string (<=4096 chars).")
        if "strict" in fn and not isinstance(fn["strict"], bool):
            raise AppError(422, "invalid_tool_schema", "Tool function strict flag must be a boolean.")
        if "parameters" in fn and fn["parameters"] is not None:
            _validate_json_schema(fn["parameters"], depth=0, state={"property_count": 0, "active_ids": set()})

    return serialized_all


def _validate_tool_choice(tool_choice: Any) -> str:
    if isinstance(tool_choice, str):
        if tool_choice not in ("none", "auto", "required"):
            raise AppError(
                422,
                "invalid_tool_schema",
                "String tool_choice must be one of: 'none', 'auto', 'required'.",
            )
        return json.dumps(tool_choice)
    if isinstance(tool_choice, dict):
        try:
            serialized = json.dumps(tool_choice)
        except (TypeError, ValueError) as exc:
            raise AppError(422, "invalid_tool_schema", "tool_choice must be valid JSON.") from exc
        if len(serialized.encode("utf-8")) > _MAX_TOOL_CHOICE_BYTES:
            raise AppError(422, "invalid_tool_schema", f"tool_choice exceeds {_MAX_TOOL_CHOICE_BYTES} bytes.")
        fn = tool_choice.get("function")
        if (
            tool_choice.get("type") != "function"
            or not isinstance(fn, dict)
            or not isinstance(fn.get("name"), str)
            or not _TOOL_NAME_RE.match(fn["name"])
        ):
            raise AppError(
                422,
                "invalid_tool_schema",
                "Object tool_choice must specify type='function' and a valid function.name.",
            )
        return serialized
    raise AppError(422, "invalid_tool_schema", "tool_choice must be a string or object.")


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
    """Public engine metadata exposing product version, engine ruleset version, active layers, and ML metrics."""
    ml = get_model_metadata()
    settings = get_settings()
    return {
        "app_version": settings.APP_VERSION,
        "engine_version": ENGINE_VERSION,
        "status": "operational",
        "layers": [
            "unicode_nfkc_and_obfuscation_normalizer",
            "script_and_language_detector",
            "pluggable_translation_assisted_inspection",
            "multi_encoding_decoder_base64_hex_url_rot13_leet_homoglyph_spaced",
            "deterministic_policy_and_regex_detectors",
            "pii_luhn_and_secret_entropy_redactor",
            "semantic_intent_classifier",
            "dual_head_ml_threat_classifier",
            "output_leakage_and_safety_guard",
        ],
        "multilingual": {
            "translation_provider": settings.TRANSLATION_PROVIDER,
            "translation_configured": settings.TRANSLATION_PROVIDER != "none",
            "translation_failure_mode": settings.TRANSLATION_FAILURE_MODE,
            "translation_unconfigured_mode": settings.TRANSLATION_UNCONFIGURED_MODE,
            "original_text_preserved": True,
        },
        "ml_model": ml,
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/multilingual/capabilities")
def multilingual_capabilities_endpoint():
    """Public dynamic language capability registry & open-source engine catalog (no secrets/URLs)."""
    from engine.language_registry import OPEN_SOURCE_ENGINE_CATALOG, get_language_registry

    settings = get_settings()
    reg = get_language_registry()
    return {
        "app_version": settings.APP_VERSION,
        "translation_provider": settings.TRANSLATION_PROVIDER,
        "translation_configured": settings.TRANSLATION_PROVIDER != "none",
        "translation_failure_mode": settings.TRANSLATION_FAILURE_MODE,
        "translation_unconfigured_mode": settings.TRANSLATION_UNCONFIGURED_MODE,
        "summary": reg.summary(),
        "open_source_engines": [
            {
                "engine_id": e.engine_id,
                "name": e.name,
                "license": e.license,
                "commercial_allowed": e.commercial_allowed,
                "approx_languages": e.approx_languages,
                "approx_disk_mb": e.approx_disk_mb,
                "approx_ram_mb": e.approx_ram_mb,
                "supports_direct_to_en": e.supports_direct_to_en,
                "supports_pivot": e.supports_pivot,
                "notes": e.notes,
            }
            for e in OPEN_SOURCE_ENGINE_CATALOG.values()
        ],
        "languages": reg.list_languages(),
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
        "detected_language": result.detected_language,
        "translation_status": result.translation_status,
        "translation_degraded": result.translation_degraded,
        "original_text_preserved": result.original_text_preserved,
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
        "detected_language": result.detected_language,
        "translation_status": result.translation_status,
        "translation_degraded": result.translation_degraded,
        "original_text_preserved": result.original_text_preserved,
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

    # Validate & inspect caller-supplied tool definitions, JSON Schemas, and tool_choice before forwarding
    if body.tools is not None:
        inspectable_parts.append(_validate_tool_definitions(body.tools))

    if body.tool_choice is not None:
        inspectable_parts.append(_validate_tool_choice(body.tool_choice))
        if isinstance(body.tool_choice, dict) and body.tool_choice.get("type") == "function":
            chosen_fn = (body.tool_choice.get("function") or {}).get("name")
            declared_names = {
                t["function"]["name"]
                for t in (body.tools or [])
                if isinstance(t, dict) and isinstance(t.get("function"), dict) and isinstance(t["function"].get("name"), str)
            }
            if not body.tools or chosen_fn not in declared_names:
                raise AppError(
                    422,
                    "invalid_tool_schema",
                    "tool_choice references a function name that is not declared in tools.",
                )

    system_prompt = "\n\n".join(system_parts) if system_parts else None
    if system_prompt and len(system_prompt) > 65536:
        raise AppError(
            413,
            "payload_too_large",
            "Combined system/developer instructions exceed the 65,536-character inspection limit.",
        )

    if not inspectable_parts:
        if system_prompt and system_prompt.strip():
            # Ensure system-only requests are still inspected explicitly
            combined_prompt = system_prompt
        else:
            fallback = _extract_message_text(body.messages[-1].content) or ""
            if not fallback.strip():
                raise AppError(422, "validation_error", "At least one non-empty message is required.")
            combined_prompt = fallback
    else:
        combined_prompt = "\n\n".join(inspectable_parts)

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
        "detected_language": outcome.get("detected_language"),
        "translation_status": outcome.get("translation_status"),
        "translation_degraded": outcome.get("translation_degraded", False),
        "output_detected_language": outcome.get("output_detected_language"),
        "output_translation_status": outcome.get("output_translation_status"),
        "original_text_preserved": True,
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
        "detected_language": result.detected_language,
        "language_confidence": result.language_confidence,
        "is_mixed_language": result.is_mixed_language,
        "translation_status": result.translation_status,
        "translation_provider": result.translation_provider,
        "translation_degraded": result.translation_degraded,
        "translation_latency_ms": result.translation_latency_ms,
        "original_text_preserved": result.original_text_preserved,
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
