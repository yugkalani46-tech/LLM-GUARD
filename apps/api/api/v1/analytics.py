from collections import Counter, defaultdict
from datetime import datetime, timezone
import re
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from core.database import get_db
from core.logging import request_id_ctx
from core.security import AuthContext, require_permission
from models.entities import EventFinding, SecurityEvent
from services.analytics_service import (
    get_activity_patterns,
    get_benchmark_trends,
    get_category_trends,
    get_distribution_analytics,
    get_summary_analytics,
    get_timeseries_analytics,
    resolve_date_window,
)
from services.policy_service import record_audit
from services.report_service import build_excel_report, build_pdf_report

router = APIRouter(tags=["Analytics & Threats"])


def _safe_filename(prefix: str, ext: str, range_key: str) -> str:
    clean_range = re.sub(r"[^a-z0-9_-]", "", (range_key or "report").lower())[:24] or "report"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"{prefix}_{clean_range}_{stamp}.{ext}"


@router.get("/analytics/summary")
def analytics_summary(
    range: Optional[str] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=366),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        days=days,
        start_date=start_date,
        end_date=end_date,
        default_range="30d",
    )
    data = get_summary_analytics(db, auth.workspace_id, window)
    data["request_id"] = request_id_ctx.get("-")
    return data


@router.get("/analytics/timeseries")
def analytics_timeseries(
    range: Optional[str] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=366),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        days=days,
        start_date=start_date,
        end_date=end_date,
        default_range="7d",
    )
    series = get_timeseries_analytics(db, auth.workspace_id, window)
    return {"period": window.to_dict(), "series": series, "request_id": request_id_ctx.get("-")}


@router.get("/analytics/distributions")
def analytics_distributions(
    range: Optional[str] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=366),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        days=days,
        start_date=start_date,
        end_date=end_date,
        default_range="30d",
    )
    data = get_distribution_analytics(db, auth.workspace_id, window)
    data["period"] = window.to_dict()
    data["request_id"] = request_id_ctx.get("-")
    return data


@router.get("/analytics/activity-patterns")
def analytics_activity_patterns(
    range: Optional[str] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=366),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        days=days,
        start_date=start_date,
        end_date=end_date,
        default_range="30d",
    )
    data = get_activity_patterns(db, auth.workspace_id, window)
    data["period"] = window.to_dict()
    data["request_id"] = request_id_ctx.get("-")
    return data


@router.get("/analytics/category-trends")
def analytics_category_trends(
    range: Optional[str] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=366),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        days=days,
        start_date=start_date,
        end_date=end_date,
        default_range="30d",
    )
    data = get_category_trends(db, auth.workspace_id, window)
    data["period"] = window.to_dict()
    data["request_id"] = request_id_ctx.get("-")
    return data


@router.get("/analytics/benchmark-trends")
def analytics_benchmark_trends(
    limit: int = Query(default=20, ge=1, le=100),
    auth: AuthContext = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
):
    items = get_benchmark_trends(db, auth.workspace_id, limit=limit)
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/analytics/export/xlsx")
def export_analytics_xlsx(
    range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        start_date=start_date,
        end_date=end_date,
        default_range="30d",
    )
    payload = build_excel_report(db, auth.workspace_id, window)
    record_audit(
        db,
        auth.workspace_id,
        auth.user_id,
        auth.user_email or "api_key",
        "report.export_xlsx",
        "analytics_report",
        window.range_key,
        {"range": window.range_key, "start": window.start.isoformat(), "end": window.end.isoformat(), "bytes": len(payload)},
    )
    db.commit()
    filename = _safe_filename("llm_guard_report", "xlsx", window.range_key)
    return Response(
        content=payload,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/analytics/export/pdf")
def export_analytics_pdf(
    range: Optional[str] = Query(default=None),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
):
    window = resolve_date_window(
        range_key=range,
        start_date=start_date,
        end_date=end_date,
        default_range="30d",
    )
    payload = build_pdf_report(db, auth.workspace_id, window)
    record_audit(
        db,
        auth.workspace_id,
        auth.user_id,
        auth.user_email or "api_key",
        "report.export_pdf",
        "analytics_report",
        window.range_key,
        {"range": window.range_key, "start": window.start.isoformat(), "end": window.end.isoformat(), "bytes": len(payload)},
    )
    db.commit()
    filename = _safe_filename("llm_guard_report", "pdf", window.range_key)
    return Response(
        content=payload,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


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
