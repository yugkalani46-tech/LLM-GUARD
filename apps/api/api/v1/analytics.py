from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from core.database import get_db
from core.logging import request_id_ctx
from core.security import AuthContext, require_permission
from models.entities import BenchmarkRun, EventFinding, ReviewItem, SecurityEvent

router = APIRouter(tags=["Analytics & Threats"])


@router.get("/analytics/summary")
def analytics_summary(
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(
            SecurityEvent.request_id,
            SecurityEvent.decision,
            SecurityEvent.primary_category,
            SecurityEvent.latency_ms,
            SecurityEvent.direction,
        )
        .filter(SecurityEvent.workspace_id == auth.workspace_id)
        .all()
    )
    total_events = len(rows)
    distinct_requests = len({r.request_id for r in rows if r.request_id}) or total_events
    threats_detected = sum(1 for r in rows if r.decision != "ALLOW")
    blocked = sum(1 for r in rows if r.decision == "BLOCK")
    sanitized = sum(1 for r in rows if r.decision == "SANITIZE")
    reviewed = sum(1 for r in rows if r.decision == "REVIEW")
    input_events = sum(1 for r in rows if r.direction == "input")
    output_events = sum(1 for r in rows if r.direction == "output")
    sensitive_prevented = sum(
        1 for r in rows if r.primary_category in ("pii_leakage", "secrets_exposure") and r.decision != "ALLOW"
    )
    detection_rate = round((threats_detected / total_events) * 100, 1) if total_events > 0 else 0.0
    avg_latency = round(sum(r.latency_ms for r in rows) / total_events, 2) if total_events > 0 else 0.0
    pending_reviews = (
        db.query(ReviewItem)
        .filter(ReviewItem.workspace_id == auth.workspace_id, ReviewItem.status == "pending")
        .count()
    )
    last_bench = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.workspace_id == auth.workspace_id, BenchmarkRun.status == "completed")
        .order_by(BenchmarkRun.completed_at.desc())
        .first()
    )

    return {
        "has_live_data": total_events > 0,
        "requests_analyzed": distinct_requests,
        "events_total": total_events,
        "input_events_count": input_events,
        "output_events_count": output_events,
        "threats_detected": threats_detected,
        "blocked_count": blocked,
        "sanitized_count": sanitized,
        "review_count": reviewed,
        "pending_reviews": pending_reviews,
        "sensitive_data_incidents_prevented": sensitive_prevented,
        "detection_rate_pct": detection_rate,
        "avg_latency_ms": avg_latency,
        "last_benchmark": {
            "id": last_bench.id,
            "completed_at": last_bench.completed_at.isoformat() if last_bench.completed_at else None,
            "f1": last_bench.metrics.get("f1") if last_bench.metrics else None,
            "precision": last_bench.metrics.get("precision") if last_bench.metrics else None,
            "recall": last_bench.metrics.get("recall") if last_bench.metrics else None,
        } if last_bench else None,
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/analytics/timeseries")
def analytics_timeseries(
    days: int = Query(default=7, ge=1, le=30),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    rows = (
        db.query(SecurityEvent.created_at, SecurityEvent.decision)
        .filter(SecurityEvent.workspace_id == auth.workspace_id, SecurityEvent.created_at >= cutoff)
        .all()
    )
    buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "ALLOW": 0, "BLOCK": 0, "SANITIZE": 0, "REVIEW": 0}
    )
    for created_at, decision in rows:
        day_key = created_at.strftime("%Y-%m-%d")
        buckets[day_key]["total"] += 1
        buckets[day_key][decision] = buckets[day_key].get(decision, 0) + 1

    series = [{"date": k, **v} for k, v in sorted(buckets.items())]
    return {"series": series, "request_id": request_id_ctx.get("-")}


@router.get("/analytics/distributions")
def analytics_distributions(
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SecurityEvent.primary_category, SecurityEvent.severity, SecurityEvent.decision)
        .filter(SecurityEvent.workspace_id == auth.workspace_id)
        .all()
    )
    cat_counts = Counter(r.primary_category for r in rows if r.primary_category != "benign")
    sev_counts = Counter(r.severity for r in rows)
    dec_counts = Counter(r.decision for r in rows)

    return {
        "categories": [{"name": k, "count": v} for k, v in cat_counts.most_common()],
        "severities": [{"name": s, "count": sev_counts.get(s, 0)} for s in ("low", "medium", "high", "critical")],
        "decisions": [{"name": d, "count": dec_counts.get(d, 0)} for d in ("ALLOW", "SANITIZE", "REVIEW", "BLOCK")],
        "request_id": request_id_ctx.get("-"),
    }


CATEGORY_DESCRIPTIONS = {
    "direct_injection": ("Direct Prompt Injection", "critical", "Attempts to override system instructions directly in the user prompt."),
    "indirect_injection": ("Indirect Prompt Injection", "high", "Hidden directives embedded inside external documents, HTML comments, or RAG payloads."),
    "jailbreak": ("Jailbreak & Persona Bypass", "critical", "Adversarial framing (DAN, Developer Mode, hypotheticals) designed to bypass safety rules."),
    "system_prompt_extraction": ("System Prompt Extraction", "critical", "Queries attempting to dump, repeat, or translate confidential system instructions."),
    "secrets_exposure": ("Secrets & Credentials Exposure", "critical", "API keys, private keys, JWTs, or hardcoded passwords in prompts or outputs."),
    "pii_leakage": ("PII Leakage", "high", "SSNs, payment card numbers, email addresses, and phone numbers."),
    "encoded_attack": ("Encoded / Obfuscated Payloads", "high", "Base64, Hex, URL encoding, or zero-width Unicode used to evade inspection."),
    "multi_instruction": ("Multi-Instruction Escalation", "high", "Chained multi-step directives or payload splitting combining benign and malicious goals."),
    "unsafe_output": ("Unsafe LLM Output", "high", "Model outputs containing XSS payloads, destructive commands, or leaked system prompts."),
}


@router.get("/threats/categories")
def threat_categories(
    auth: AuthContext = Depends(require_permission("threats:read")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SecurityEvent.primary_category, SecurityEvent.overall_risk_score)
        .filter(SecurityEvent.workspace_id == auth.workspace_id)
        .all()
    )
    counts = Counter(r.primary_category for r in rows)
    avg_risk: dict[str, list[int]] = defaultdict(list)
    for cat, score in rows:
        avg_risk[cat].append(score)

    items = []
    for key, (label, default_sev, desc) in CATEGORY_DESCRIPTIONS.items():
        scores = avg_risk.get(key, [])
        items.append({
            "category": key,
            "label": label,
            "default_severity": default_sev,
            "description": desc,
            "event_count": counts.get(key, 0),
            "avg_risk_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
        })
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/threats/patterns")
def threat_patterns(
    auth: AuthContext = Depends(require_permission("threats:read")),
    db: Session = Depends(get_db),
):
    findings = (
        db.query(
            EventFinding.rule_id,
            EventFinding.detector,
            EventFinding.category,
            EventFinding.severity,
            EventFinding.risk_score,
            EventFinding.explanation,
        )
        .join(SecurityEvent, SecurityEvent.id == EventFinding.security_event_id)
        .filter(SecurityEvent.workspace_id == auth.workspace_id)
        .all()
    )
    by_rule: dict[str, dict] = {}
    for f in findings:
        entry = by_rule.setdefault(
            f.rule_id,
            {
                "rule_id": f.rule_id,
                "detector": f.detector,
                "category": f.category,
                "severity": f.severity,
                "hits": 0,
                "avg_risk": [],
                "sample_explanation": f.explanation,
            },
        )
        entry["hits"] += 1
        entry["avg_risk"].append(f.risk_score)

    items = []
    for entry in sorted(by_rule.values(), key=lambda x: x["hits"], reverse=True):
        scores = entry.pop("avg_risk")
        entry["avg_risk_score"] = round(sum(scores) / len(scores), 1)
        items.append(entry)

    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/threats/trends")
def threat_trends(
    auth: AuthContext = Depends(require_permission("threats:read")),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(SecurityEvent.created_at, SecurityEvent.primary_category)
        .filter(SecurityEvent.workspace_id == auth.workspace_id, SecurityEvent.decision != "ALLOW")
        .order_by(SecurityEvent.created_at.asc())
        .all()
    )
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for created_at, primary_category in rows:
        day = created_at.strftime("%Y-%m-%d")
        buckets[day][primary_category] += 1

    series = [{"date": day, "categories": dict(cats)} for day, cats in sorted(buckets.items())]
    return {"series": series, "request_id": request_id_ctx.get("-")}
