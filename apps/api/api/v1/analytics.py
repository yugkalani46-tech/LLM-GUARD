from collections import defaultdict
from datetime import datetime, timezone
import re
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy import DateTime, func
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
        db.query(
            SecurityEvent.primary_category,
            func.count(SecurityEvent.id).label("cnt"),
            func.coalesce(func.avg(SecurityEvent.overall_risk_score), 0.0).label("avg_risk"),
        )
        .filter(SecurityEvent.workspace_id == auth.workspace_id)
        .group_by(SecurityEvent.primary_category)
        .all()
    )
    stats = {r.primary_category: (int(r.cnt), round(float(r.avg_risk or 0.0), 1)) for r in rows}

    items = []
    for key, (label, default_sev, desc) in CATEGORY_DESCRIPTIONS.items():
        cnt, avg_risk = stats.get(key, (0, 0.0))
        items.append({
            "category": key,
            "label": label,
            "default_severity": default_sev,
            "description": desc,
            "event_count": cnt,
            "avg_risk_score": avg_risk,
        })
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/threats/patterns")
def threat_patterns(
    auth: AuthContext = Depends(require_permission("threats:read")),
    db: Session = Depends(get_db),
):
    agg_rows = (
        db.query(
            EventFinding.rule_id,
            func.count(EventFinding.id).label("hits"),
            func.coalesce(func.avg(EventFinding.risk_score), 0.0).label("avg_risk_score"),
        )
        .join(SecurityEvent, SecurityEvent.id == EventFinding.security_event_id)
        .filter(SecurityEvent.workspace_id == auth.workspace_id)
        .group_by(EventFinding.rule_id)
        .order_by(func.count(EventFinding.id).desc())
        .limit(100)
        .all()
    )
    if not agg_rows:
        return {"items": [], "request_id": request_id_ctx.get("-")}

    top_rule_ids = [r.rule_id for r in agg_rows]
    # Fetch one consistent representative finding per rule_id (highest risk_score, tie-broken by id)
    # so detector/category/severity/explanation always come from the same row (never text-ordered MAX).
    rep_rows = (
        db.query(
            EventFinding.rule_id,
            EventFinding.detector,
            EventFinding.category,
            EventFinding.severity,
            EventFinding.explanation,
        )
        .join(SecurityEvent, SecurityEvent.id == EventFinding.security_event_id)
        .filter(
            SecurityEvent.workspace_id == auth.workspace_id,
            EventFinding.rule_id.in_(top_rule_ids),
        )
        .distinct(EventFinding.rule_id)
        .order_by(EventFinding.rule_id.asc(), EventFinding.risk_score.desc(), EventFinding.id.desc())
        .all()
    )
    rep_map = {r.rule_id: r for r in rep_rows}

    items = []
    for r in agg_rows:
        rep = rep_map.get(r.rule_id)
        if not rep:
            continue
        items.append({
            "rule_id": r.rule_id,
            "detector": rep.detector,
            "category": rep.category,
            "severity": rep.severity,
            "hits": int(r.hits or 0),
            "avg_risk_score": round(float(r.avg_risk_score or 0.0), 1),
            "sample_explanation": rep.explanation or "",
        })
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/threats/trends")
def threat_trends(
    auth: AuthContext = Depends(require_permission("threats:read")),
    db: Session = Depends(get_db),
):
    day_bucket = func.date_trunc("day", func.timezone("UTC", SecurityEvent.created_at)).cast(
        DateTime(timezone=False)
    ).label("day")
    rows = (
        db.query(
            day_bucket,
            SecurityEvent.primary_category,
            func.count(SecurityEvent.id).label("cnt"),
        )
        .filter(SecurityEvent.workspace_id == auth.workspace_id, SecurityEvent.decision != "ALLOW")
        .group_by(day_bucket, SecurityEvent.primary_category)
        .order_by(day_bucket.asc())
        .all()
    )
    buckets: dict[str, dict[str, int]] = defaultdict(dict)
    for day_dt, primary_category, cnt in rows:
        buckets[day_dt.strftime("%Y-%m-%d")][primary_category] = int(cnt or 0)

    series = [{"date": day, "categories": dict(cats)} for day, cats in sorted(buckets.items())]
    return {"series": series, "request_id": request_id_ctx.get("-")}
