import hashlib
import time
from typing import Dict, List, Optional

from engine.detectors import run_detectors
from engine.ml_classifier import predict_threat
from engine.normalizer import normalize_input
from engine.sanitizer import build_redacted_excerpt, sanitize_text
from engine.types import (
    DECISION_PRECEDENCE,
    Decision,
    Finding,
    InspectionResult,
    PolicyConfig,
    Severity,
)

ENGINE_VERSION = "2.0.0"

ALL_CATEGORIES = [
    "direct_injection",
    "indirect_injection",
    "jailbreak",
    "system_prompt_extraction",
    "secrets_exposure",
    "pii_leakage",
    "encoded_attack",
    "multi_instruction",
    "unsafe_output",
]


def _score_to_severity(score: int) -> Severity:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _compute_scores(findings: List[Finding]) -> tuple[Dict[str, int], int]:
    cat_scores: Dict[str, int] = {}
    for f in findings:
        prev = cat_scores.get(f.category, 0)
        if f.risk_score > prev:
            cat_scores[f.category] = f.risk_score

    if not cat_scores:
        return {}, 0

    sorted_scores = sorted(cat_scores.values(), reverse=True)
    # Primary max score + small multi-category boost (capped at 100)
    boost = min(15, sum(int(s * 0.1) for s in sorted_scores[1:]))
    overall = min(100, sorted_scores[0] + boost)
    return cat_scores, overall


def _evaluate_policy(
    findings: List[Finding],
    cat_scores: Dict[str, int],
    overall_score: int,
    policy: PolicyConfig,
) -> tuple[Decision, str, str]:
    if not findings:
        return "ALLOW", "No security threats or sensitive data patterns detected.", "Allow request to proceed."

    chosen: Decision = "ALLOW"
    reasons: List[str] = []

    # 1. Evaluate enabled policy rules (most restrictive wins ties)
    rules_by_cat: Dict[str, list] = {}
    for r in policy.rules:
        if r.is_enabled:
            rules_by_cat.setdefault(r.category, []).append(r)

    for cat, score in cat_scores.items():
        matched_rules = rules_by_cat.get(cat, [])
        if matched_rules:
            for rule in sorted(matched_rules, key=lambda x: x.priority):
                if score >= rule.threshold:
                    if DECISION_PRECEDENCE[rule.action] > DECISION_PRECEDENCE[chosen]:
                        chosen = rule.action
                    reasons.append(f"Rule '{rule.name}' triggered ({cat}: {score} >= {rule.threshold} -> {rule.action})")

    # 2. Fallback to global policy thresholds
    threshold_decision: Decision = "ALLOW"
    if overall_score >= policy.block_threshold:
        threshold_decision = "BLOCK"
    elif overall_score >= policy.review_threshold:
        threshold_decision = "REVIEW"
    elif overall_score >= policy.sanitize_threshold:
        threshold_decision = "SANITIZE"

    if DECISION_PRECEDENCE[threshold_decision] > DECISION_PRECEDENCE[chosen]:
        chosen = threshold_decision
        reasons.append(f"Overall risk score {overall_score} met threshold for {threshold_decision}")

    # 3. Audit-only mode logs findings but permits traffic
    if policy.enforcement_mode == "audit_only" and chosen != "ALLOW":
        audit_note = f"[AUDIT_ONLY: would have decided {chosen}] " + "; ".join(reasons)
        return "ALLOW", audit_note, "Monitor in audit logs; enforcement is currently in audit_only mode."

    rec_map = {
        "BLOCK": "Reject request immediately; do not forward to LLM provider.",
        "REVIEW": "Hold request in analyst review queue (HTTP 202); do not forward to LLM provider.",
        "SANITIZE": "Apply redaction/neutralization and reinspect before forwarding.",
        "ALLOW": "Allow request to proceed.",
    }
    return chosen, "; ".join(reasons) if reasons else f"Evaluated overall risk score {overall_score}.", rec_map[chosen]


def inspect_text(
    text: str,
    policy: Optional[PolicyConfig] = None,
    direction: str = "input",
    engine_version: str = ENGINE_VERSION,
) -> InspectionResult:
    start = time.perf_counter()
    active_policy = policy or PolicyConfig()
    payload_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    redacted_excerpt = build_redacted_excerpt(text)

    try:
        norm = normalize_input(text)
        findings = run_detectors(norm, direction=direction)
        ml_pred = predict_threat(norm.normalized_text)
        cat_scores, overall_score = _compute_scores(findings)
        severity = _score_to_severity(overall_score)
        primary_category = max(cat_scores, key=cat_scores.get) if cat_scores else "benign"

        decision, reason, recommended_action = _evaluate_policy(
            findings, cat_scores, overall_score, active_policy
        )

        sanitized_text: Optional[str] = None
        if decision == "SANITIZE":
            sanitized_text, _ = sanitize_text(norm.normalized_text)
        elif decision == "ALLOW":
            sanitized_text = norm.normalized_text

        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        return InspectionResult(
            decision=decision,
            severity=severity,
            overall_risk_score=overall_score,
            primary_category=primary_category,
            category_scores=cat_scores,
            findings=findings,
            reason=reason,
            recommended_action=recommended_action,
            normalized_text=norm.normalized_text,
            sanitized_text=sanitized_text,
            payload_hash=payload_hash,
            redacted_excerpt=redacted_excerpt,
            latency_ms=elapsed_ms,
            engine_version=engine_version,
            decoded_segments_count=len(norm.decoded_segments),
            ml_threat_probability=ml_pred.threat_probability if ml_pred else None,
            ml_predicted_class=ml_pred.predicted_class if ml_pred else None,
            ml_model_version=ml_pred.model_version if ml_pred else None,
        )
    except Exception:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
        fail_decision: Decision = "BLOCK" if active_policy.fail_mode == "closed" else "ALLOW"
        return InspectionResult(
            decision=fail_decision,
            severity="high" if fail_decision == "BLOCK" else "low",
            overall_risk_score=100 if fail_decision == "BLOCK" else 0,
            primary_category="engine_error",
            category_scores={},
            findings=[],
            reason=f"Security engine encountered an error; applied fail-{active_policy.fail_mode} policy.",
            recommended_action="Inspect engine logs.",
            normalized_text="",
            sanitized_text=None,
            payload_hash=payload_hash,
            redacted_excerpt="[ERROR_DURING_INSPECTION]",
            latency_ms=elapsed_ms,
            engine_version=engine_version,
            decoded_segments_count=0,
        )
