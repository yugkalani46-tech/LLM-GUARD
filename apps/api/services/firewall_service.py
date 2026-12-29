import uuid
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from core.errors import AppError
from core.logging import request_id_ctx
from engine import DECISION_PRECEDENCE, ENGINE_VERSION, InspectionResult, inspect_text
from models.entities import EventFinding, ProviderCredential, ReviewItem, SecurityEvent, Workspace
from providers import get_llm_provider
from services.policy_service import record_audit, resolve_active_policy_version, to_engine_policy


def _effective_request_id() -> str:
    rid = request_id_ctx.get("-")
    if not rid or rid == "-":
        return str(uuid.uuid4())
    return rid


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
    request_id: Optional[str] = None,
    commit: bool = True,
) -> SecurityEvent:
    rid = request_id or _effective_request_id()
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

    if commit:
        db.commit()
        db.refresh(event)
    else:
        db.flush()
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
    if not workspace:
        raise AppError(404, "workspace_not_found", "Workspace not found.")
    pv = resolve_active_policy_version(db, workspace_id, policy_id=policy_id, policy_version_id=policy_version_id)
    policy_cfg = to_engine_policy(pv)
    if override_fail_mode in ("closed", "open"):
        policy_cfg.fail_mode = override_fail_mode

    rid = _effective_request_id()
    result = inspect_text(text, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)
    outcome_map = {
        "BLOCK": "blocked",
        "REVIEW": "held_for_review",
        "SANITIZE": "sanitized",
        "ALLOW": "allowed",
    }
    event = _persist_event(
        db=db,
        workspace=workspace,
        result=result,
        source=source,
        direction="input",
        policy_version_id=pv.id if pv else None,
        raw_text=text,
        llm_called=False,
        outcome=outcome_map[result.decision],
        request_id=rid,
        commit=False,
    )
    if result.decision == "REVIEW":
        record_audit(
            db,
            workspace.id,
            None,
            "firewall",
            "firewall.input_held_for_review",
            "security_event",
            event.id,
            {
                "direction": "input",
                "request_id": rid,
                "category": result.primary_category,
                "risk_score": result.overall_risk_score,
            },
        )
    db.commit()
    db.refresh(event)
    return result, event


def inspect_output_pipeline(
    db: Session,
    workspace_id: str,
    text: str,
    source: str = "output_inspect",
    policy_id: Optional[str] = None,
    override_fail_mode: Optional[str] = None,
) -> tuple[InspectionResult, SecurityEvent]:
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    if not workspace:
        raise AppError(404, "workspace_not_found", "Workspace not found.")
    pv = resolve_active_policy_version(db, workspace_id, policy_id=policy_id)
    policy_cfg = to_engine_policy(pv)
    if override_fail_mode in ("closed", "open"):
        policy_cfg.fail_mode = override_fail_mode

    rid = _effective_request_id()
    result = inspect_text(text, policy=policy_cfg, direction="output", engine_version=ENGINE_VERSION)
    outcome_map = {
        "BLOCK": "output_blocked",
        "REVIEW": "output_held_for_review",
        "SANITIZE": "output_sanitized",
        "ALLOW": "output_allowed",
    }
    event = _persist_event(
        db=db,
        workspace=workspace,
        result=result,
        source=source,
        direction="output",
        policy_version_id=pv.id if pv else None,
        raw_text=text,
        llm_called=False,
        outcome=outcome_map[result.decision],
        request_id=rid,
        commit=False,
    )
    if result.decision in ("BLOCK", "REVIEW"):
        record_audit(
            db,
            workspace.id,
            None,
            "firewall",
            "firewall.output_held_for_review" if result.decision == "REVIEW" else "firewall.output_blocked",
            "security_event",
            event.id,
            {
                "direction": "output",
                "request_id": rid,
                "category": result.primary_category,
                "risk_score": result.overall_risk_score,
            },
        )
    db.commit()
    db.refresh(event)
    return result, event


def _sanitize_tool_calls(
    tool_calls: List[Dict[str, Any]],
    policy_cfg: Any,
    direction: str = "input",
    drop_unsafe: bool = False,
) -> List[Dict[str, Any]]:
    """Inspect and sanitize tool-call argument payloads while preserving call IDs and JSON structure."""
    import json as _json

    out: List[Dict[str, Any]] = []
    for tc in tool_calls:
        tc_copy = dict(tc)
        fn = tc_copy.get("function")
        if isinstance(fn, dict):
            fn_copy = dict(fn)
            raw_args = fn_copy.get("arguments")
            args_was_structured = isinstance(raw_args, (dict, list))
            serialized_args: Optional[str] = None
            if isinstance(raw_args, str) and raw_args:
                serialized_args = raw_args
            elif args_was_structured:
                try:
                    serialized_args = _json.dumps(raw_args)
                except (TypeError, ValueError):
                    if drop_unsafe:
                        continue
                    raise AppError(400, "tool_args_sanitize_failed", "Tool-call arguments could not be serialized safely.")

            if serialized_args:
                arg_res = inspect_text(serialized_args, policy=policy_cfg, direction=direction, engine_version=ENGINE_VERSION)
                if arg_res.decision == "SANITIZE":
                    if arg_res.sanitized_text is None:
                        if drop_unsafe:
                            continue
                        raise AppError(400, "tool_args_sanitize_failed", "Tool-call arguments could not be sanitized safely.")
                    # Ensure valid JSON serialization after sanitization
                    try:
                        parsed_sanitized = _json.loads(arg_res.sanitized_text)
                        fn_copy["arguments"] = parsed_sanitized if args_was_structured else arg_res.sanitized_text
                    except Exception:
                        if drop_unsafe:
                            continue
                        raise AppError(400, "tool_args_sanitize_failed", "Sanitized tool-call arguments are no longer valid JSON.")
                elif arg_res.decision in ("BLOCK", "REVIEW"):
                    if drop_unsafe:
                        continue
                    raise AppError(
                        403 if arg_res.decision == "BLOCK" else 202,
                        "tool_args_blocked",
                        "Assistant tool-call arguments violated security policy.",
                    )
            tc_copy["function"] = fn_copy
        out.append(tc_copy)
    return out


def _sanitize_conversation_messages(
    messages: List[Dict[str, Any]],
    policy_cfg: Any,
    sanitize_system_roles: bool = True,
) -> List[Dict[str, Any]]:
    """Sanitize conversation message text plus assistant tool-call arguments when input decision is SANITIZE."""
    sanitized_messages: List[Dict[str, Any]] = []
    target_roles = (
        ("system", "developer", "user", "tool", "assistant")
        if sanitize_system_roles
        else ("user", "tool", "assistant")
    )
    for msg in messages:
        msg_copy = dict(msg)
        role = msg_copy.get("role")
        content = msg_copy.get("content")
        if role in target_roles and isinstance(content, str) and content:
            msg_res = inspect_text(content, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)
            if msg_res.decision == "SANITIZE" and msg_res.sanitized_text is not None:
                msg_copy["content"] = msg_res.sanitized_text
            elif msg_res.decision in ("BLOCK", "REVIEW"):
                msg_copy["content"] = "[REDACTED_BY_LLM_GUARD]"
        if role == "assistant" and isinstance(msg_copy.get("tool_calls"), list) and msg_copy["tool_calls"]:
            msg_copy["tool_calls"] = _sanitize_tool_calls(
                msg_copy["tool_calls"], policy_cfg, direction="input", drop_unsafe=False
            )
        sanitized_messages.append(msg_copy)
    return sanitized_messages


def _merge_inspection_results(
    base_res: InspectionResult,
    extra_res: InspectionResult,
    policy_cfg: Any,
) -> InspectionResult:
    """Merge findings and policy decision from two input segments without downgrading fail-closed decisions."""
    from engine.evaluator import _compute_scores, _evaluate_policy, _score_to_severity

    seen = {
        (f.rule_id, f.category, f.matched_label, f.span_start, f.span_end)
        for f in base_res.findings
    }
    for f in extra_res.findings:
        key = (f.rule_id, f.category, f.matched_label, f.span_start, f.span_end)
        if key not in seen:
            seen.add(key)
            base_res.findings.append(f)

    strongest_decision = base_res.decision
    strongest_reason = base_res.reason
    strongest_action = base_res.recommended_action
    if DECISION_PRECEDENCE.get(extra_res.decision, 0) > DECISION_PRECEDENCE.get(strongest_decision, 0):
        strongest_decision = extra_res.decision
        strongest_reason = extra_res.reason
        strongest_action = extra_res.recommended_action

    if base_res.findings:
        cat_scores, overall_score = _compute_scores(base_res.findings)
        merged_decision, merged_reason, merged_action = _evaluate_policy(
            base_res.findings, cat_scores, overall_score, policy_cfg
        )
        if DECISION_PRECEDENCE.get(strongest_decision, 0) > DECISION_PRECEDENCE.get(merged_decision, 0):
            merged_decision = strongest_decision
            merged_reason = strongest_reason
            merged_action = strongest_action
        base_res.category_scores = cat_scores
        base_res.overall_risk_score = max(base_res.overall_risk_score, overall_score, extra_res.overall_risk_score)
        base_res.severity = _score_to_severity(base_res.overall_risk_score)
        base_res.primary_category = max(cat_scores, key=cat_scores.get) if cat_scores else "benign"
        base_res.decision = merged_decision
        base_res.reason = merged_reason
        base_res.recommended_action = merged_action
    else:
        base_res.decision = strongest_decision
        base_res.reason = strongest_reason
        base_res.recommended_action = strongest_action
        if extra_res.overall_risk_score > base_res.overall_risk_score:
            base_res.overall_risk_score = extra_res.overall_risk_score
            base_res.severity = _score_to_severity(base_res.overall_risk_score)
            if extra_res.primary_category != "benign":
                base_res.primary_category = extra_res.primary_category
    base_res.translation_degraded = bool(base_res.translation_degraded or extra_res.translation_degraded)
    return base_res


def guard_chat_pipeline(
    db: Session,
    workspace_id: str,
    prompt: str,
    system_prompt: Optional[str] = None,
    policy_id: Optional[str] = None,
    provider_credential_id: Optional[str] = None,
    provider_name: Optional[str] = None,
    model: Optional[str] = None,
    source: str = "guard_chat",
    messages: Optional[List[Dict[str, Any]]] = None,
    temperature: Optional[float] = None,
    max_tokens: Optional[int] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    tool_choice: Optional[Any] = None,
    system_prompt_is_caller_supplied: bool = True,
) -> Dict[str, Any]:
    """
    Full guarded chat lifecycle:
    1. Inspect caller-supplied system/developer prompts AND user/conversation/tool input
    2. BLOCK or REVIEW -> never call LLM provider; persist input event
    3. SANITIZE -> reinspect sanitized text (and system_prompt/messages) before calling LLM
    4. Call LLM provider
    5. Inspect LLM output (enforces BLOCK, REVIEW fail-closed, SANITIZE, ALLOW)
    6. Persist correlated input & output events with distinct direction & findings
    """
    workspace = db.query(Workspace).filter(Workspace.id == workspace_id).first()
    if not workspace:
        raise AppError(404, "workspace_not_found", "Workspace not found.")
    pv = resolve_active_policy_version(db, workspace_id, policy_id=policy_id)
    policy_cfg = to_engine_policy(pv)
    rid = _effective_request_id()

    input_res = inspect_text(prompt, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)
    base_input_decision = input_res.decision
    system_res: Optional[InspectionResult] = None
    system_prompt_for_llm = system_prompt

    # Trust boundary: caller-supplied system/developer instructions are ALWAYS inspected
    if system_prompt and system_prompt_is_caller_supplied:
        if len(system_prompt) > 65536:
            input_res.decision = "BLOCK"
            input_res.overall_risk_score = 100
            input_res.severity = "critical"
            input_res.primary_category = "prompt_injection"
            input_res.reason = "Caller-supplied system prompt exceeded the 65,536-character inspection limit."
            input_res.recommended_action = "Reject request immediately; system prompt exceeded safe inspection size."
        else:
            system_res = inspect_text(
                system_prompt,
                policy=policy_cfg,
                direction="input",
                engine_version=ENGINE_VERSION,
            )
            input_res = _merge_inspection_results(input_res, system_res, policy_cfg)

    raw_input_for_event = (
        f"[SYSTEM]\n{system_prompt}\n\n[USER]\n{prompt}"
        if (system_prompt and system_prompt_is_caller_supplied)
        else prompt
    )
    import hashlib as _input_hashlib

    combined_input_hash = (
        _input_hashlib.sha256(raw_input_for_event.encode("utf-8", errors="replace")).hexdigest()
        if (system_prompt and system_prompt_is_caller_supplied)
        else input_res.payload_hash
    )
    input_res.payload_hash = combined_input_hash

    if input_res.decision in ("BLOCK", "REVIEW"):
        outcome = "blocked" if input_res.decision == "BLOCK" else "held_for_review"
        event = _persist_event(
            db=db,
            workspace=workspace,
            result=input_res,
            source=source,
            direction="input",
            policy_version_id=pv.id if pv else None,
            raw_text=raw_input_for_event,
            llm_called=False,
            outcome=outcome,
            request_id=rid,
            commit=False,
        )
        if input_res.decision == "REVIEW":
            record_audit(
                db,
                workspace.id,
                None,
                "firewall",
                "firewall.input_held_for_review",
                "security_event",
                event.id,
                {
                    "direction": "input",
                    "request_id": rid,
                    "category": input_res.primary_category,
                    "risk_score": input_res.overall_risk_score,
                },
            )
        db.commit()
        db.refresh(event)
        return {
            "decision": input_res.decision,
            "input_decision": input_res.decision,
            "event_id": event.id,
            "input_event_id": event.id,
            "output_event_id": None,
            "request_id": event.request_id,
            "primary_category": input_res.primary_category,
            "severity": input_res.severity,
            "overall_risk_score": input_res.overall_risk_score,
            "llm_called": False,
            "response_text": None,
            "output_decision": None,
            "sanitized_input": input_res.sanitized_text,
            "detected_language": input_res.detected_language,
            "language_confidence": input_res.language_confidence,
            "is_mixed_language": input_res.is_mixed_language,
            "translation_status": input_res.translation_status,
            "translation_degraded": input_res.translation_degraded,
            "original_text_preserved": True,
        }

    prompt_for_llm = prompt
    messages_for_llm = messages
    if input_res.decision == "SANITIZE":
        from engine.sanitizer import sanitize_text as _sanitize_input_text

        merged_escalated_to_sanitize = base_input_decision == "ALLOW"

        # 1. Sanitize & reinspect caller-supplied system prompt if needed (including merge-escalated SANITIZE)
        if system_res is not None and (system_res.decision == "SANITIZE" or merged_escalated_to_sanitize):
            if system_res.sanitized_text is None:
                sys_candidate: Optional[str] = None
            elif system_res.decision == "SANITIZE":
                sys_candidate = system_res.sanitized_text
            else:
                sys_candidate, _ = _sanitize_input_text(system_prompt or "")
            if sys_candidate is None:
                event = _persist_event(
                    db=db,
                    workspace=workspace,
                    result=input_res,
                    source=source,
                    direction="input",
                    policy_version_id=pv.id if pv else None,
                    raw_text=raw_input_for_event,
                    llm_called=False,
                    outcome="blocked_sanitize_missing",
                    request_id=rid,
                    commit=True,
                )
                return {
                    "decision": "BLOCK",
                    "input_decision": "BLOCK",
                    "event_id": event.id,
                    "input_event_id": event.id,
                    "output_event_id": None,
                    "request_id": event.request_id,
                    "primary_category": input_res.primary_category,
                    "severity": input_res.severity,
                    "overall_risk_score": input_res.overall_risk_score,
                    "llm_called": False,
                    "response_text": None,
                    "output_decision": None,
                    "sanitized_input": None,
                }
            sys_reinspect = inspect_text(
                sys_candidate,
                policy=policy_cfg,
                direction="input",
                engine_version=ENGINE_VERSION,
            )
            sys_reinspect.payload_hash = combined_input_hash
            if sys_reinspect.decision in ("BLOCK", "REVIEW"):
                outcome = "blocked_after_sanitize" if sys_reinspect.decision == "BLOCK" else "held_for_review_after_sanitize"
                event = _persist_event(
                    db=db,
                    workspace=workspace,
                    result=sys_reinspect,
                    source=source,
                    direction="input",
                    policy_version_id=pv.id if pv else None,
                    raw_text=raw_input_for_event,
                    llm_called=False,
                    outcome=outcome,
                    request_id=rid,
                    commit=False,
                )
                if sys_reinspect.decision == "REVIEW":
                    record_audit(
                        db,
                        workspace.id,
                        None,
                        "firewall",
                        "firewall.input_held_for_review",
                        "security_event",
                        event.id,
                        {
                            "direction": "input",
                            "request_id": rid,
                            "category": sys_reinspect.primary_category,
                            "risk_score": sys_reinspect.overall_risk_score,
                        },
                    )
                db.commit()
                db.refresh(event)
                return {
                    "decision": sys_reinspect.decision,
                    "input_decision": sys_reinspect.decision,
                    "event_id": event.id,
                    "input_event_id": event.id,
                    "output_event_id": None,
                    "request_id": event.request_id,
                    "primary_category": sys_reinspect.primary_category,
                    "severity": sys_reinspect.severity,
                    "overall_risk_score": sys_reinspect.overall_risk_score,
                    "llm_called": False,
                    "response_text": None,
                    "output_decision": None,
                    "sanitized_input": None,
                }
            system_prompt_for_llm = sys_candidate

        # 2. If merge escalated base prompt from ALLOW -> SANITIZE, sanitize prompt explicitly before reinspection
        if merged_escalated_to_sanitize:
            sanitized_prompt, _ = _sanitize_input_text(prompt)
            input_res.sanitized_text = sanitized_prompt

        # 3. Sanitize & reinspect user/conversation prompt if it required sanitization
        if input_res.sanitized_text is None and (system_res is None or system_res.decision != "SANITIZE"):
            event = _persist_event(
                db=db,
                workspace=workspace,
                result=input_res,
                source=source,
                direction="input",
                policy_version_id=pv.id if pv else None,
                raw_text=raw_input_for_event,
                llm_called=False,
                outcome="blocked_sanitize_missing",
                request_id=rid,
                commit=True,
            )
            return {
                "decision": "BLOCK",
                "input_decision": "BLOCK",
                "event_id": event.id,
                "input_event_id": event.id,
                "output_event_id": None,
                "request_id": event.request_id,
                "primary_category": input_res.primary_category,
                "severity": input_res.severity,
                "overall_risk_score": input_res.overall_risk_score,
                "llm_called": False,
                "response_text": None,
                "output_decision": None,
                "sanitized_input": None,
            }

        if input_res.sanitized_text is not None:
            reinspect = inspect_text(
                input_res.sanitized_text,
                policy=policy_cfg,
                direction="input",
                engine_version=ENGINE_VERSION,
            )
            reinspect.payload_hash = combined_input_hash
            if reinspect.decision in ("BLOCK", "REVIEW"):
                outcome = "blocked_after_sanitize" if reinspect.decision == "BLOCK" else "held_for_review_after_sanitize"
                event = _persist_event(
                    db=db,
                    workspace=workspace,
                    result=reinspect,
                    source=source,
                    direction="input",
                    policy_version_id=pv.id if pv else None,
                    raw_text=raw_input_for_event,
                    llm_called=False,
                    outcome=outcome,
                    request_id=rid,
                    commit=False,
                )
                if reinspect.decision == "REVIEW":
                    record_audit(
                        db,
                        workspace.id,
                        None,
                        "firewall",
                        "firewall.input_held_for_review",
                        "security_event",
                        event.id,
                        {
                            "direction": "input",
                            "request_id": rid,
                            "category": reinspect.primary_category,
                            "risk_score": reinspect.overall_risk_score,
                        },
                    )
                db.commit()
                db.refresh(event)
                return {
                    "decision": reinspect.decision,
                    "input_decision": reinspect.decision,
                    "event_id": event.id,
                    "input_event_id": event.id,
                    "output_event_id": None,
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

        if messages is not None:
            messages_for_llm = _sanitize_conversation_messages(
                messages,
                policy_cfg,
                sanitize_system_roles=system_prompt_is_caller_supplied,
            )

    # Resolve workspace provider credential (unless explicit mock in dev/test)
    cred = None
    if provider_name != "mock":
        cred_q = db.query(ProviderCredential).filter(
            ProviderCredential.workspace_id == workspace_id,
            ProviderCredential.is_enabled.is_(True),
        )
        if provider_credential_id:
            cred = cred_q.filter(ProviderCredential.id == provider_credential_id).first()
            if not cred:
                raise AppError(
                    404,
                    "provider_not_found",
                    "Requested provider credential was not found or is disabled in this workspace.",
                )
        else:
            cred = cred_q.order_by(
                ProviderCredential.is_default.desc(),
                ProviderCredential.created_at.desc(),
            ).first()

    # Call LLM Provider
    provider = get_llm_provider(provider_name=provider_name, credential=cred)
    llm_resp = provider.generate(
        prompt=prompt_for_llm,
        system_prompt=system_prompt_for_llm,
        model=model,
        messages=messages_for_llm,
        temperature=temperature,
        max_tokens=max_tokens,
        tools=tools,
        tool_choice=tool_choice,
    )

    # Output Inspection — inspect content AND every tool_call separately so nothing falls past truncation
    import hashlib as _hashlib
    import json as _json
    from engine.evaluator import _compute_scores, _evaluate_policy, _score_to_severity
    from engine.sanitizer import sanitize_text as _sanitize_text

    content_text = llm_resp.content or ""
    raw_tool_calls = getattr(llm_resp, "tool_calls", None)
    inspection_payload = content_text
    if raw_tool_calls:
        inspection_payload = (content_text + "\n" + _json.dumps(raw_tool_calls)).strip()

    # Keep base inspection scoped to content when present, or full tool_calls if empty & within cap
    base_input = content_text if content_text else (inspection_payload if len(inspection_payload) <= 65536 else "")
    output_res = inspect_text(
        base_input,
        policy=policy_cfg,
        direction="output",
        engine_version=ENGINE_VERSION,
    )
    # Always hash the complete persisted payload regardless of per-part inspection
    output_res.payload_hash = _hashlib.sha256(
        inspection_payload.encode("utf-8", errors="replace")
    ).hexdigest()

    final_tool_calls = raw_tool_calls
    if raw_tool_calls:
        seen_findings = {
            (f.rule_id, f.category, f.matched_label, f.span_start, f.span_end)
            for f in output_res.findings
        }
        safe_calls: List[Dict[str, Any]] = []
        oversized_tool_call = False
        already_inspected_full_tools = (not content_text) and len(inspection_payload) <= 65536
        # Track strongest individual decision so fail-closed BLOCK (e.g. engine_error with empty findings) is never downgraded
        strongest_decision = output_res.decision
        strongest_reason = output_res.reason
        strongest_action = output_res.recommended_action
        search_cursor = len(content_text)
        for tc in raw_tool_calls:
            tc_str = _json.dumps(tc)
            if len(tc_str) > 65536:
                oversized_tool_call = True
                strongest_decision = "BLOCK"
                strongest_reason = "Serialized tool call exceeded the 65,536-character inspection limit."
                strongest_action = "Reject response immediately; tool call exceeded safe inspection size."
                continue
            tc_offset = inspection_payload.find(tc_str, search_cursor)
            if tc_offset >= 0:
                search_cursor = tc_offset + len(tc_str)
            tc_res = inspect_text(tc_str, policy=policy_cfg, direction="output", engine_version=ENGINE_VERSION)
            output_res.translation_degraded = bool(output_res.translation_degraded or tc_res.translation_degraded)
            if DECISION_PRECEDENCE.get(tc_res.decision, 0) > DECISION_PRECEDENCE.get(strongest_decision, 0):
                strongest_decision = tc_res.decision
                strongest_reason = tc_res.reason
                strongest_action = tc_res.recommended_action
            if not already_inspected_full_tools:
                for f in tc_res.findings:
                    if tc_offset >= 0 and f.span_start is not None and f.span_end is not None:
                        f.span_start += tc_offset
                        f.span_end += tc_offset
                    key = (f.rule_id, f.category, f.matched_label, f.span_start, f.span_end)
                    if key not in seen_findings:
                        seen_findings.add(key)
                        output_res.findings.append(f)
            if tc_res.decision == "ALLOW":
                safe_calls.append(tc)
            elif tc_res.decision == "SANITIZE":
                sanitized_one = _sanitize_tool_calls([tc], policy_cfg, direction="output", drop_unsafe=True)
                safe_calls.extend(sanitized_one)

        # Re-evaluate response-level policy against ALL merged findings (preserving multi-category risk boost)
        if not already_inspected_full_tools and output_res.findings:
            cat_scores, overall_score = _compute_scores(output_res.findings)
            merged_decision, merged_reason, merged_action = _evaluate_policy(
                output_res.findings, cat_scores, overall_score, policy_cfg
            )
            if DECISION_PRECEDENCE.get(strongest_decision, 0) > DECISION_PRECEDENCE.get(merged_decision, 0):
                merged_decision = strongest_decision
                merged_reason = strongest_reason
                merged_action = strongest_action
            output_res.category_scores = cat_scores
            output_res.overall_risk_score = overall_score
            output_res.severity = _score_to_severity(overall_score)
            output_res.primary_category = max(cat_scores, key=cat_scores.get) if cat_scores else "benign"
            output_res.decision = merged_decision
            output_res.reason = merged_reason
            output_res.recommended_action = merged_action
            if merged_decision == "SANITIZE" and content_text:
                sanitized_content, _ = _sanitize_text(content_text)
                output_res.sanitized_text = sanitized_content
        elif DECISION_PRECEDENCE.get(strongest_decision, 0) > DECISION_PRECEDENCE.get(output_res.decision, 0):
            output_res.decision = strongest_decision
            output_res.reason = strongest_reason
            output_res.recommended_action = strongest_action

        if oversized_tool_call:
            output_res.decision = "BLOCK"
            output_res.overall_risk_score = 100
            output_res.severity = "critical"
            output_res.reason = "Serialized tool call exceeded the 65,536-character inspection limit."
            output_res.recommended_action = "Reject response immediately; tool call exceeded safe inspection size."

        final_tool_calls = safe_calls if safe_calls else None

    # Fail closed if model output text itself exceeded the 65,536-character inspection boundary
    if len(content_text) > 65536:
        output_res.decision = "BLOCK"
        output_res.overall_risk_score = 100
        output_res.severity = "critical"
        output_res.primary_category = "unsafe_output"
        output_res.reason = "Model output exceeded the 65,536-character inspection limit."
        output_res.recommended_action = "Reject response immediately; output exceeded safe inspection size."

    # Strict output enforcement for ALL 4 decisions: BLOCK, REVIEW, SANITIZE, ALLOW
    if output_res.decision == "BLOCK":
        final_text: Optional[str] = None
        final_tool_calls = None
        output_outcome = "output_blocked"
    elif output_res.decision == "REVIEW":
        # Fail-closed: NEVER pass unreviewed output or tool calls to caller
        final_text = None
        final_tool_calls = None
        output_outcome = "output_held_for_review"
    elif output_res.decision == "SANITIZE":
        if output_res.sanitized_text is not None:
            final_text = output_res.sanitized_text
            output_outcome = "output_sanitized"
        elif final_tool_calls:
            final_text = ""
            output_outcome = "output_sanitized"
        else:
            # Fail-closed if sanitizer failed to produce sanitized text
            output_res.decision = "BLOCK"
            output_res.overall_risk_score = max(output_res.overall_risk_score, 85)
            output_res.severity = _score_to_severity(output_res.overall_risk_score)
            final_text = None
            final_tool_calls = None
            output_outcome = "output_blocked"
    else:
        final_text = llm_resp.content
        output_outcome = "output_allowed"

    # Persist correlated input and output events accurately with distinct directions & findings
    input_outcome = "sanitized" if input_res.decision == "SANITIZE" else "allowed"
    input_event = _persist_event(
        db=db,
        workspace=workspace,
        result=input_res,
        source=source,
        direction="input",
        policy_version_id=pv.id if pv else None,
        raw_text=raw_input_for_event,
        llm_called=True,
        outcome=input_outcome,
        request_id=rid,
        commit=False,
    )
    output_event = _persist_event(
        db=db,
        workspace=workspace,
        result=output_res,
        source=source,
        direction="output",
        policy_version_id=pv.id if pv else None,
        raw_text=inspection_payload,
        llm_called=True,
        outcome=output_outcome,
        request_id=rid,
        commit=False,
    )

    if output_res.decision in ("BLOCK", "REVIEW"):
        record_audit(
            db,
            workspace.id,
            None,
            "firewall",
            "firewall.output_held_for_review" if output_res.decision == "REVIEW" else "firewall.output_blocked",
            "security_event",
            output_event.id,
            {
                "direction": "output",
                "request_id": rid,
                "category": output_res.primary_category,
                "risk_score": output_res.overall_risk_score,
            },
        )

    db.commit()
    db.refresh(input_event)
    db.refresh(output_event)

    # Effective overall decision respects precedence BLOCK > REVIEW > SANITIZE > ALLOW
    if DECISION_PRECEDENCE[output_res.decision] > DECISION_PRECEDENCE[input_res.decision]:
        effective_decision = output_res.decision
        primary_res = output_res
        primary_event = output_event
    else:
        effective_decision = input_res.decision
        primary_res = input_res if input_res.decision != "ALLOW" else output_res
        primary_event = input_event if input_res.decision != "ALLOW" else output_event

    return {
        "decision": effective_decision,
        "input_decision": input_res.decision,
        "output_decision": output_res.decision,
        "event_id": primary_event.id,
        "input_event_id": input_event.id,
        "output_event_id": output_event.id,
        "request_id": rid,
        "primary_category": primary_res.primary_category,
        "severity": primary_res.severity,
        "overall_risk_score": primary_res.overall_risk_score,
        "llm_called": True,
        "provider": llm_resp.provider,
        "model": llm_resp.model,
        "tokens_used": llm_resp.tokens_used,
        "prompt_tokens": getattr(llm_resp, "prompt_tokens", 0),
        "completion_tokens": getattr(llm_resp, "completion_tokens", 0),
        "tool_calls": final_tool_calls,
        "finish_reason": getattr(llm_resp, "finish_reason", "stop"),
        "response_text": final_text,
        "output_category": output_res.primary_category,
        "output_severity": output_res.severity,
        "output_risk_score": output_res.overall_risk_score,
        "sanitized_input": input_res.sanitized_text if input_res.decision == "SANITIZE" else None,
        "detected_language": input_res.detected_language,
        "language_confidence": input_res.language_confidence,
        "is_mixed_language": input_res.is_mixed_language,
        "translation_status": input_res.translation_status,
        "translation_degraded": input_res.translation_degraded or output_res.translation_degraded,
        "output_detected_language": output_res.detected_language,
        "output_translation_status": output_res.translation_status,
        "original_text_preserved": True,
    }
