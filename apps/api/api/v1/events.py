from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session, joinedload, selectinload

from core.database import get_db
from core.errors import AppError
from core.logging import request_id_ctx
from core.security import AuthContext, require_any_permission, require_permission
from models.entities import BenchmarkCase, ReviewItem, SecurityEvent
from schemas.api import ResolveReviewRequest
from services.policy_service import record_audit

router = APIRouter(tags=["Security Events & Reviews"])


def _serialize_event(e: SecurityEvent, include_findings: bool = False) -> dict:
    data = {
        "id": e.id,
        "request_id": e.request_id,
        "source": e.source,
        "direction": e.direction,
        "policy_version_id": e.policy_version_id,
        "engine_version": e.engine_version,
        "decision": e.decision,
        "severity": e.severity,
        "overall_risk_score": e.overall_risk_score,
        "primary_category": e.primary_category,
        "reason": e.reason,
        "recommended_action": e.recommended_action,
        "payload_hash": e.payload_hash,
        "redacted_excerpt": e.redacted_excerpt,
        "sanitized_excerpt": e.sanitized_excerpt,
        "category_scores": e.category_scores,
        "latency_ms": e.latency_ms,
        "llm_called": e.llm_called,
        "outcome": e.outcome,
        "created_at": e.created_at.isoformat(),
    }
    if include_findings:
        data["findings"] = [
            {
                "id": f.id,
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
            for f in e.findings
        ]
        if e.review_item:
            data["review_item"] = {
                "id": e.review_item.id,
                "status": e.review_item.status,
                "resolution_notes": e.review_item.resolution_notes,
                "resolved_at": e.review_item.resolved_at.isoformat() if e.review_item.resolved_at else None,
            }
    return data


@router.get("/events")
def list_events(
    cursor: Optional[str] = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    decision: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    direction: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    sort: str = Query(default="created_at_desc"),
    auth: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
):
    q = db.query(SecurityEvent).filter(SecurityEvent.workspace_id == auth.workspace_id)
    if decision:
        q = q.filter(SecurityEvent.decision == decision.upper())
    if severity:
        q = q.filter(SecurityEvent.severity == severity.lower())
    if category:
        q = q.filter(SecurityEvent.primary_category == category)
    if direction:
        q = q.filter(SecurityEvent.direction == direction.lower())
    if search:
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        term = f"%{escaped}%"
        q = q.filter(
            or_(
                SecurityEvent.request_id.ilike(term, escape="\\"),
                SecurityEvent.redacted_excerpt.ilike(term, escape="\\"),
                SecurityEvent.primary_category.ilike(term, escape="\\"),
                SecurityEvent.reason.ilike(term, escape="\\"),
            )
        )

    if sort == "risk_desc":
        if cursor and cursor.count("|") == 2:
            score_str, ts_str, cid = cursor.split("|", 2)
            try:
                cursor_score = int(score_str)
                cursor_dt = datetime.fromisoformat(ts_str)
                q = q.filter(
                    or_(
                        SecurityEvent.overall_risk_score < cursor_score,
                        and_(
                            SecurityEvent.overall_risk_score == cursor_score,
                            or_(
                                SecurityEvent.created_at < cursor_dt,
                                and_(
                                    SecurityEvent.created_at == cursor_dt,
                                    SecurityEvent.id < cid,
                                ),
                            ),
                        ),
                    )
                )
            except ValueError:
                pass
        q = q.order_by(
            SecurityEvent.overall_risk_score.desc(),
            SecurityEvent.created_at.desc(),
            SecurityEvent.id.desc(),
        )
    else:
        if cursor and "|" in cursor:
            ts_str, cid = cursor.split("|", 1)
            try:
                cursor_dt = datetime.fromisoformat(ts_str)
                q = q.filter(
                    or_(
                        SecurityEvent.created_at < cursor_dt,
                        and_(SecurityEvent.created_at == cursor_dt, SecurityEvent.id < cid),
                    )
                )
            except ValueError:
                pass
        q = q.order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc())

    rows = q.limit(limit + 1).all()
    has_more = len(rows) > limit
    items = rows[:limit]
    if has_more and items:
        last = items[-1]
        next_cursor = (
            f"{last.overall_risk_score}|{last.created_at.isoformat()}|{last.id}"
            if sort == "risk_desc"
            else f"{last.created_at.isoformat()}|{last.id}"
        )
    else:
        next_cursor = None

    return {
        "items": [_serialize_event(e) for e in items],
        "next_cursor": next_cursor,
        "has_more": has_more,
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: str,
    auth: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
):
    event = (
        db.query(SecurityEvent)
        .options(selectinload(SecurityEvent.findings), joinedload(SecurityEvent.review_item))
        .filter(SecurityEvent.id == event_id, SecurityEvent.workspace_id == auth.workspace_id)
        .first()
    )
    if not event:
        raise AppError(404, "event_not_found", "Security event not found.")

    related_cases = (
        db.query(BenchmarkCase)
        .filter(BenchmarkCase.category == event.primary_category)
        .limit(3)
        .all()
    )
    data = _serialize_event(event, include_findings=True)
    data["related_benchmark_cases"] = [
        {
            "id": c.id,
            "case_code": c.case_code,
            "category": c.category,
            "expected_decision": c.expected_decision,
            "severity": c.severity,
            "notes": c.notes,
        }
        for c in related_cases
    ]
    data["request_id"] = request_id_ctx.get("-")
    return data


class ReportVerdictRequest(BaseModel):
    reason: str = Field(default="Reported as wrong verdict from console.", max_length=500)


@router.post("/events/{event_id}/report")
def report_wrong_verdict(
    event_id: str,
    body: ReportVerdictRequest,
    auth: AuthContext = Depends(require_any_permission(["reviews:resolve", "playground:run"])),
    db: Session = Depends(get_db),
):
    """Queue a security event for human review when a user flags an incorrect verdict."""
    event = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id == event_id, SecurityEvent.workspace_id == auth.workspace_id)
        .with_for_update()
        .first()
    )
    if not event:
        raise AppError(404, "event_not_found", "Security event not found.")

    existing = (
        db.query(ReviewItem)
        .filter(ReviewItem.event_id == event.id, ReviewItem.workspace_id == auth.workspace_id)
        .with_for_update()
        .first()
    )
    if existing and existing.status == "pending":
        return {
            "id": existing.id,
            "event_id": event.id,
            "status": existing.status,
            "already_queued": True,
            "request_id": request_id_ctx.get("-"),
        }

    reason_text = (body.reason or "Reported as wrong verdict.").strip()
    if existing:
        existing.status = "pending"
        existing.resolution_notes = f"Re-opened: {reason_text}"
        existing.resolved_by_user_id = None
        existing.resolved_at = None
        review = existing
    else:
        review = ReviewItem(
            workspace_id=auth.workspace_id,
            event_id=event.id,
            status="pending",
            resolution_notes=f"Reported: {reason_text}",
        )
        db.add(review)
    event.outcome = "review_pending"
    db.flush()

    record_audit(
        db,
        auth.workspace_id,
        auth.user_id,
        auth.user_email or "api_key",
        "event.verdict_reported",
        "security_event",
        event.id,
        {"review_id": review.id, "request_id": request_id_ctx.get("-")},
    )
    db.commit()
    return {
        "id": review.id,
        "event_id": event.id,
        "status": review.status,
        "already_queued": False,
        "request_id": request_id_ctx.get("-"),
    }


@router.get("/reviews")
def list_reviews(
    status: Optional[str] = Query(default="pending"),
    auth: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
):
    q = (
        db.query(ReviewItem)
        .options(joinedload(ReviewItem.event))
        .filter(ReviewItem.workspace_id == auth.workspace_id)
    )
    if status and status != "all":
        q = q.filter(ReviewItem.status == status)
    items = q.order_by(ReviewItem.created_at.desc()).limit(100).all()

    out = []
    for r in items:
        ev = r.event
        out.append({
            "id": r.id,
            "status": r.status,
            "resolution_notes": r.resolution_notes,
            "created_at": r.created_at.isoformat(),
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
            "event": _serialize_event(ev) if ev else None,
        })
    return {"items": out, "request_id": request_id_ctx.get("-")}


@router.post("/reviews/{review_id}/resolve")
def resolve_review(
    review_id: str,
    body: ResolveReviewRequest,
    auth: AuthContext = Depends(require_permission("reviews:resolve")),
    db: Session = Depends(get_db),
):
    item = (
        db.query(ReviewItem)
        .filter(ReviewItem.id == review_id, ReviewItem.workspace_id == auth.workspace_id)
        .with_for_update()
        .first()
    )
    if not item:
        raise AppError(404, "review_not_found", "Review item not found.")
    if item.status != "pending":
        raise AppError(409, "review_already_resolved", f"Review item has already been {item.status}.")

    item.status = body.status
    item.resolution_notes = body.notes.strip()
    item.resolved_by_user_id = auth.user_id
    item.resolved_at = datetime.now(timezone.utc)
    if item.event:
        item.event.outcome = f"review_{body.status}"

    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "review.resolved", "review_item", item.id,
        {"status": body.status},
    )
    db.commit()
    return {
        "id": item.id,
        "status": item.status,
        "resolved_at": item.resolved_at.isoformat() if item.resolved_at else None,
        "request_id": request_id_ctx.get("-"),
    }
