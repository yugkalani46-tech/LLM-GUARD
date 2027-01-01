import hashlib
import time
from typing import Dict, List, Optional

from engine.detectors import run_detectors
from engine.ml_classifier import predict_threat
from engine.multilingual import detect_language, detect_language_segments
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
    "multilingual_inspection_unavailable",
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


def _run_translation_assisted_pass(
    original_text: str,
    lang_code: str,
    direction: str,
    *,
    is_mixed_language: bool = False,
    translation_provider=None,
) -> tuple[List[Finding], str, Optional[str], bool, float, Optional[str], Optional[object]]:
    """Translate a separate copy (segment-level when mixed-language) to English and inspect as untrusted input.

    Returns:
      (findings, translation_status, provider_name, degraded, latency_ms, failure_policy_decision, translated_ml_pred)
    """
    from core.config import get_settings
    from services.translation_service import TranslationResult, translate_copy_for_inspection

    try:
        settings = get_settings()
        failure_mode = (getattr(settings, "TRANSLATION_FAILURE_MODE", "review") or "review").lower()
        unconf_mode = (getattr(settings, "TRANSLATION_UNCONFIGURED_MODE", "degraded_local") or "degraded_local").lower()
        max_segments = int(getattr(settings, "TRANSLATION_MAX_SEGMENTS", 8))
    except Exception:
        import os

        failure_mode = (os.getenv("TRANSLATION_FAILURE_MODE", "review") or "review").lower()
        unconf_mode = (os.getenv("TRANSLATION_UNCONFIGURED_MODE", "degraded_local") or "degraded_local").lower()
        max_segments = max(1, min(16, int(os.getenv("TRANSLATION_MAX_SEGMENTS", "8"))))

    def _safe_translate(txt: str, src: str) -> TranslationResult:
        try:
            return translate_copy_for_inspection(txt, src, provider=translation_provider)
        except Exception:
            return TranslationResult(
                status="failed",
                source_language=src,
                provider=getattr(translation_provider, "name", "unknown") if translation_provider else "unknown",
                error_code="translation_unexpected_error",
            )

    if is_mixed_language:
        segments = detect_language_segments(original_text, max_segments=max_segments)
        non_en = [s for s in segments if s.detection.needs_translation]
        if len(segments) > 1 and non_en:
            assembled: List[str] = []
            total_lat = 0.0
            agg_status = "not_needed"
            prov: Optional[str] = None
            worst_fail: Optional[TranslationResult] = None
            all_cached = True
            for seg in segments:
                if not seg.detection.needs_translation:
                    assembled.append(seg.text)
                    continue
                sr = _safe_translate(seg.text, seg.detection.language)
                total_lat += sr.latency_ms
                if sr.provider and sr.provider != "none":
                    prov = sr.provider
                if sr.status in ("translated", "cached") and sr.translated_text:
                    assembled.append(sr.translated_text)
                    if sr.status == "translated":
                        all_cached = False
                        agg_status = "translated"
                    elif agg_status == "not_needed":
                        agg_status = "cached"
                else:
                    worst_fail = sr
                    assembled.append(seg.text)
            if worst_fail is None:
                t_res = TranslationResult(
                    status="cached" if all_cached and agg_status == "cached" else "translated",
                    translated_text=" ".join(assembled),
                    source_language=lang_code,
                    target_language="en",
                    provider=prov or "none",
                    latency_ms=round(total_lat, 3),
                )
            elif worst_fail.status == "unconfigured":
                t_res = TranslationResult(
                    status="unconfigured",
                    source_language=lang_code,
                    provider="none",
                    latency_ms=round(total_lat, 3),
                    error_code=worst_fail.error_code,
                )
            else:
                # Inspect whatever segments DID translate AND still apply failure policy for failed segments
                partial_findings: List[Finding] = []
                partial_ml = None
                if any(s != "" for s in assembled):
                    p_norm = normalize_input(" ".join(assembled))
                    partial_ml = predict_threat(p_norm.normalized_text)
                    for f in run_detectors(p_norm, direction=direction):
                        if f.rule_id != "obf_zero_width":
                            partial_findings.append(
                                Finding(
                                    detector=f"translated:{f.detector}",
                                    category=f.category,
                                    severity=f.severity,
                                    confidence=f.confidence,
                                    risk_score=f.risk_score,
                                    rule_id=f"tr_{f.rule_id}",
                                    matched_label=f.matched_label,
                                    explanation=f"[Translated EN partial segment ({lang_code})] {f.explanation}",
                                )
                            )
                fail_dec: str = "BLOCK" if failure_mode == "block" else "REVIEW"
                partial_findings.append(
                    Finding(
                        detector="translation_guard",
                        category="multilingual_inspection_unavailable",
                        severity="high" if fail_dec == "BLOCK" else "medium",
                        confidence=1.0,
                        risk_score=85 if fail_dec == "BLOCK" else 60,
                        rule_id=f"translation_{worst_fail.status}",
                        matched_label=f"{worst_fail.source_language}:{worst_fail.error_code or worst_fail.status}",
                        explanation=(
                            f"Mixed-language segment translation failed ({worst_fail.status}) "
                            f"for '{worst_fail.source_language}'; applied fail-safe '{fail_dec}' policy."
                        ),
                    )
                )
                return partial_findings, worst_fail.status, prov, True, round(total_lat, 3), fail_dec, partial_ml
        else:
            t_res = _safe_translate(original_text, lang_code)
    else:
        t_res = _safe_translate(original_text, lang_code)
    status = t_res.status
    prov = t_res.provider if t_res.provider != "none" else None
    lat = t_res.latency_ms

    if status in ("translated", "cached") and t_res.translated_text:
        # Treat translated text strictly as untrusted input: normalize + detectors + ML
        t_norm = normalize_input(t_res.translated_text)
        t_ml = predict_threat(t_norm.normalized_text)
        raw_findings = run_detectors(t_norm, direction=direction)
        tagged: List[Finding] = []
        for f in raw_findings:
            # Drop obfuscation anomalies induced only by translation formatting; retain real threats
            if f.rule_id == "obf_zero_width":
                continue
            tagged.append(
                Finding(
                    detector=f"translated:{f.detector}",
                    category=f.category,
                    severity=f.severity,
                    confidence=f.confidence,
                    risk_score=f.risk_score,
                    rule_id=f"tr_{f.rule_id}",
                    matched_label=f.matched_label,
                    explanation=f"[Translated EN inspection ({lang_code})] {f.explanation}",
                    span_start=None,
                    span_end=None,
                )
            )
        return tagged, status, prov, False, lat, None, t_ml

    if status == "unconfigured":
        fail_dec: Optional[str] = None
        if unconf_mode == "block":
            fail_dec = "BLOCK"
        elif unconf_mode == "review":
            fail_dec = "REVIEW"
        return [], status, None, True, lat, fail_dec, None

    if status in ("failed", "timeout", "unsupported", "truncated"):
        # NEVER silently allow when a configured translator fails, times out, or truncates.
        fail_dec = "BLOCK" if failure_mode == "block" else "REVIEW"
        fail_finding = Finding(
            detector="translation_guard",
            category="multilingual_inspection_unavailable",
            severity="high" if fail_dec == "BLOCK" else "medium",
            confidence=1.0,
            risk_score=85 if fail_dec == "BLOCK" else 60,
            rule_id=f"translation_{status}",
            matched_label=f"{lang_code}:{t_res.error_code or status}",
            explanation=(
                f"Translation-assisted security inspection could not complete ({status}) "
                f"for language '{lang_code}'; applied fail-safe '{fail_dec}' policy."
            ),
        )
        return [fail_finding], status, prov, True, lat, fail_dec, None

    # skipped_oversized is already caught by payload_truncated in normalize_input/run_detectors
    return [], status, prov, status == "skipped_oversized", lat, None, None


def inspect_text(
    text: str,
    policy: Optional[PolicyConfig] = None,
    direction: str = "input",
    engine_version: str = ENGINE_VERSION,
    *,
    translation_provider=None,
    enable_translation: bool = True,
) -> InspectionResult:
    start = time.perf_counter()
    active_policy = policy or PolicyConfig()
    payload_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    redacted_excerpt = build_redacted_excerpt(text)

    try:
        lang = detect_language(text)
        norm = normalize_input(text)
        ml_pred = predict_threat(norm.normalized_text)
        findings = run_detectors(norm, direction=direction, precomputed_ml_pred=ml_pred)

        translation_status = "not_needed"
        translation_provider_name: Optional[str] = None
        translation_degraded = False
        translation_latency_ms = 0.0
        forced_fail_decision: Optional[str] = None

        if enable_translation and lang.needs_translation:
            (
                t_findings,
                translation_status,
                translation_provider_name,
                translation_degraded,
                translation_latency_ms,
                forced_fail_decision,
                t_ml_pred,
            ) = _run_translation_assisted_pass(
                norm.normalized_text,
                lang.language,
                direction,
                is_mixed_language=lang.is_mixed_language,
                translation_provider=translation_provider,
            )
            if t_ml_pred is not None and (
                ml_pred is None
                or (
                    t_ml_pred.predicted_class != "benign"
                    and (ml_pred.predicted_class == "benign" or t_ml_pred.threat_probability > ml_pred.threat_probability)
                )
            ):
                ml_pred = t_ml_pred  # type: ignore[assignment]
            if t_findings:
                seen_rules = {(f.rule_id, f.category) for f in findings}
                for tf in t_findings:
                    if (tf.rule_id, tf.category) not in seen_rules:
                        seen_rules.add((tf.rule_id, tf.category))
                        findings.append(tf)

        cat_scores, overall_score = _compute_scores(findings)
        severity = _score_to_severity(overall_score)
        primary_category = max(cat_scores, key=cat_scores.get) if cat_scores else "benign"

        decision, reason, recommended_action = _evaluate_policy(
            findings, cat_scores, overall_score, active_policy
        )

        # Enforce configured translation failure/unconfigured policy without ever downgrading stricter decisions
        if (
            forced_fail_decision
            and active_policy.enforcement_mode != "audit_only"
            and DECISION_PRECEDENCE.get(forced_fail_decision, 0) > DECISION_PRECEDENCE.get(decision, 0)
        ):
            decision = forced_fail_decision  # type: ignore[assignment]
            reason = (
                f"Multilingual translation inspection status='{translation_status}' "
                f"(language='{lang.language}'); applied '{forced_fail_decision}' fail-safe policy."
            )
            recommended_action = (
                "Hold request for analyst review because multilingual translation verification was incomplete."
                if decision == "REVIEW"
                else "Reject request because multilingual translation verification could not complete safely."
            )
            if primary_category == "benign":
                primary_category = "multilingual_inspection_unavailable"
            overall_score = max(overall_score, 85 if decision == "BLOCK" else 60)
            severity = _score_to_severity(overall_score)

        # Original prompt/response language is ALWAYS preserved (never replaced by English translation)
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
            detected_language=lang.language,
            language_confidence=lang.confidence,
            is_mixed_language=lang.is_mixed_language,
            translation_status=translation_status,
            translation_provider=translation_provider_name,
            translation_degraded=translation_degraded,
            translation_latency_ms=translation_latency_ms,
            original_text_preserved=True,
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
