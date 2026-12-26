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


def _sanitize_conversation_messages(
    messages: List[Dict[str, Any]],
    policy_cfg: Any,
) -> List[Dict[str, Any]]:
    """Sanitize user/tool text in multi-turn messages when overall input decision is SANITIZE."""
    sanitized_messages: List[Dict[str, Any]] = []
    for msg in messages:
        msg_copy = dict(msg)
        role = msg_copy.get("role")
        content = msg_copy.get("content")
        if role in ("user", "tool") and isinstance(content, str) and content:
            msg_res = inspect_text(content, policy=policy_cfg, direction="input", engine_version=ENGINE_VERSION)
            if msg_res.decision == "SANITIZE" and msg_res.sanitized_text is not None:
                msg_copy["content"] = msg_res.sanitized_text
            elif msg_res.decision in ("BLOCK", "REVIEW"):
                msg_copy["content"] = "[REDACTED_BY_LLM_GUARD]"
        sanitized_messages.append(msg_copy)
    return sanitized_messages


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
) -> Dict[str, Any]:
    """
    Full guarded chat lifecycle:
    1. Inspect input
    2. BLOCK or REVIEW -> never call LLM provider; persist input event
    3. SANITIZE -> reinspect sanitized text before calling LLM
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

    if input_res.decision in ("BLOCK", "REVIEW"):
        outcome = "blocked" if input_res.decision == "BLOCK" else "held_for_review"
        event = _persist_event(
            db=db,
            workspace=workspace,
            result=input_res,
            source=source,
            direction="input",
            policy_version_id=pv.id if pv else None,
            raw_text=prompt,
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
        }

    prompt_for_llm = prompt
    messages_for_llm = messages
    if input_res.decision == "SANITIZE":
        if input_res.sanitized_text is None:
            event = _persist_event(
                db=db,
                workspace=workspace,
                result=input_res,
                source=source,
                direction="input",
                policy_version_id=pv.id if pv else None,
                raw_text=prompt,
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

        # Reinspect sanitized input before forwarding to LLM
        reinspect = inspect_text(
            input_res.sanitized_text,
            policy=policy_cfg,
            direction="input",
            engine_version=ENGINE_VERSION,
        )
        if reinspect.decision in ("BLOCK", "REVIEW"):
            outcome = "blocked_after_sanitize" if reinspect.decision == "BLOCK" else "held_for_review_after_sanitize"
            event = _persist_event(
                db=db,
                workspace=workspace,
                result=reinspect,
                source=source,
                direction="input",
                policy_version_id=pv.id if pv else None,
                raw_text=prompt,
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
            messages_for_llm = _sanitize_conversation_messages(messages, policy_cfg)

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
        system_prompt=system_prompt,
        model=model,
        messages=messages_for_llm,
        temperature=temperature,
        max_tokens=max_tokens,
        tools=tools,
        tool_choice=tool_choice,
    )

    # Output Inspection (inspect content + any serialized tool_calls)
    inspection_payload = llm_resp.content or ""
    if getattr(llm_resp, "tool_calls", None):
        import json as _json
        inspection_payload = (inspection_payload + "\n" + _json.dumps(llm_resp.tool_calls)).strip()

    output_res = inspect_text(
        inspection_payload,
        policy=policy_cfg,
        direction="output",
        engine_version=ENGINE_VERSION,
    )

    # Strict output enforcement for ALL 4 decisions: BLOCK, REVIEW, SANITIZE, ALLOW
    final_tool_calls = getattr(llm_resp, "tool_calls", None)
    if output_res.decision == "BLOCK":
        final_text: Optional[str] = None
        final_tool_calls = None
        output_outcome = "output_blocked"
    elif output_res.decision == "REVIEW":
        # Fail-closed: NEVER pass unreviewed output to caller
        final_text = None
        final_tool_calls = None
        output_outcome = "output_held_for_review"
    elif output_res.decision == "SANITIZE":
        if output_res.sanitized_text is not None:
            final_text = output_res.sanitized_text
            output_outcome = "output_sanitized"
        else:
            # Fail-closed if sanitizer failed to produce sanitized text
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
        raw_text=prompt,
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
    }
