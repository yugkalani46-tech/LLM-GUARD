"""
SQL-aggregated workspace analytics service for LLM Guard v2.4.

Security & accuracy guarantees:
- Every query is strictly filtered by `workspace_id`.
- Uses SQL aggregations (`COUNT`, `COUNT(DISTINCT ...)`, `AVG`, `MIN`, `MAX`, `GROUP BY`)
  so large historical tables are never loaded into application memory.
- Explicitly separates distinct `requests_analyzed` (`COUNT(DISTINCT request_id)`)
  from total `events_total` (input + output + chat inspection rows) to avoid double counting.
- Computes equivalent previous-period deltas for meaningful period-over-period comparisons.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import DateTime, case, func
from sqlalchemy.orm import Session

from core.errors import AppError
from models.entities import BenchmarkDataset, BenchmarkRun, ReviewItem, SecurityEvent

RANGE_DAYS_MAP: Dict[str, int] = {
    "24h": 1,
    "7d": 7,
    "weekly": 7,
    "30d": 30,
    "monthly": 30,
    "90d": 90,
}
MAX_CUSTOM_RANGE_DAYS = 366


@dataclass(frozen=True)
class DateWindow:
    range_key: str
    start: datetime
    end: datetime
    prev_start: datetime
    prev_end: datetime
    granularity: str  # "hour" | "day"

    @property
    def label(self) -> str:
        return f"{self.start.strftime('%Y-%m-%d')} to {self.end.strftime('%Y-%m-%d')}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "range": self.range_key,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "prev_start": self.prev_start.isoformat(),
            "prev_end": self.prev_end.isoformat(),
            "granularity": self.granularity,
            "days": max(1, int(round((self.end - self.start).total_seconds() / 86400))),
        }


def _parse_iso_date(raw: str, *, end_of_day: bool = False) -> datetime:
    cleaned = (raw or "").strip()
    if not cleaned:
        raise AppError(400, "invalid_date", "Date parameter cannot be empty.")
    try:
        if len(cleaned) == 10:
            dt = datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if end_of_day:
                dt = dt + timedelta(days=1) - timedelta(microseconds=1)
            return dt
        norm = cleaned.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError as exc:
        raise AppError(
            400,
            "invalid_date",
            "Date must use YYYY-MM-DD or ISO-8601 format.",
        ) from exc


def resolve_date_window(
    *,
    range_key: Optional[str] = None,
    days: Optional[int] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    default_range: str = "7d",
) -> DateWindow:
    now = datetime.now(timezone.utc)
    if start_date or end_date:
        if not start_date or not end_date:
            raise AppError(
                400,
                "invalid_date_range",
                "Both start_date and end_date are required for a custom range.",
            )
        start = _parse_iso_date(start_date, end_of_day=False)
        end = _parse_iso_date(end_date, end_of_day=True)
        if end < start:
            raise AppError(400, "invalid_date_range", "end_date must be on or after start_date.")
        span = end - start
        if span > timedelta(days=MAX_CUSTOM_RANGE_DAYS):
            raise AppError(
                400,
                "date_range_too_large",
                f"Custom date range cannot exceed {MAX_CUSTOM_RANGE_DAYS} days.",
            )
        granularity = "hour" if span <= timedelta(hours=48) else "day"
        prev_end = start
        prev_start = prev_end - span
        return DateWindow(
            range_key="custom",
            start=start,
            end=end,
            prev_start=prev_start,
            prev_end=prev_end,
            granularity=granularity,
        )

    if range_key:
        norm_key = range_key.strip().lower()
        if norm_key not in RANGE_DAYS_MAP:
            raise AppError(
                400,
                "invalid_range",
                f"Unsupported range. Allowed values: {', '.join(sorted(RANGE_DAYS_MAP.keys()))}, custom.",
            )
        span_days = RANGE_DAYS_MAP[norm_key]
        resolved_key = norm_key
    elif days is not None:
        if days < 1 or days > MAX_CUSTOM_RANGE_DAYS:
            raise AppError(400, "invalid_range", f"days must be between 1 and {MAX_CUSTOM_RANGE_DAYS}.")
        span_days = days
        resolved_key = "24h" if days == 1 else f"{days}d"
    else:
        resolved_key = default_range
        span_days = RANGE_DAYS_MAP[default_range]

    end = now
    start = end - timedelta(days=span_days)
    prev_end = start
    prev_start = prev_end - timedelta(days=span_days)
    granularity = "hour" if span_days <= 2 else "day"
    return DateWindow(
        range_key=resolved_key,
        start=start,
        end=end,
        prev_start=prev_start,
        prev_end=prev_end,
        granularity=granularity,
    )


def _compute_period_kpis(
    db: Session,
    workspace_id: str,
    start: datetime,
    end: datetime,
    *,
    inclusive_end: bool = True,
) -> Dict[str, Any]:
    end_clause = SecurityEvent.created_at <= end if inclusive_end else SecurityEvent.created_at < end
    row = (
        db.query(
            func.count(SecurityEvent.id).label("events_total"),
            func.count(func.distinct(SecurityEvent.request_id)).label("requests_analyzed"),
            func.coalesce(func.sum(case((SecurityEvent.decision != "ALLOW", 1), else_=0)), 0).label("threats_detected"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "BLOCK", 1), else_=0)), 0).label("blocked_count"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "SANITIZE", 1), else_=0)), 0).label("sanitized_count"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "REVIEW", 1), else_=0)), 0).label("review_count"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "ALLOW", 1), else_=0)), 0).label("allowed_count"),
            func.coalesce(func.sum(case((SecurityEvent.direction == "input", 1), else_=0)), 0).label("input_events_count"),
            func.coalesce(func.sum(case((SecurityEvent.direction == "output", 1), else_=0)), 0).label("output_events_count"),
            func.coalesce(func.sum(case((SecurityEvent.direction == "chat", 1), else_=0)), 0).label("chat_events_count"),
            func.coalesce(
                func.sum(
                    case(
                        (
                            (SecurityEvent.primary_category.in_(("pii_leakage", "secrets_exposure")))
                            & (SecurityEvent.decision != "ALLOW"),
                            1,
                        ),
                        else_=0,
                    )
                ),
                0,
            ).label("sensitive_prevented"),
            func.coalesce(func.avg(SecurityEvent.latency_ms), 0.0).label("avg_latency_ms"),
            func.coalesce(func.min(SecurityEvent.latency_ms), 0.0).label("min_latency_ms"),
            func.coalesce(func.max(SecurityEvent.latency_ms), 0.0).label("max_latency_ms"),
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= start,
            end_clause,
        )
        .one()
    )
    events_total = int(row.events_total or 0)
    requests_analyzed = int(row.requests_analyzed or 0) or events_total
    threats = int(row.threats_detected or 0)
    detection_rate = round((threats / events_total) * 100.0, 1) if events_total > 0 else 0.0
    return {
        "requests_analyzed": requests_analyzed,
        "events_total": events_total,
        "input_events_count": int(row.input_events_count or 0),
        "output_events_count": int(row.output_events_count or 0),
        "chat_events_count": int(row.chat_events_count or 0),
        "threats_detected": threats,
        "allowed_count": int(row.allowed_count or 0),
        "blocked_count": int(row.blocked_count or 0),
        "sanitized_count": int(row.sanitized_count or 0),
        "review_count": int(row.review_count or 0),
        "sensitive_data_incidents_prevented": int(row.sensitive_prevented or 0),
        "detection_rate_pct": detection_rate,
        "avg_latency_ms": round(float(row.avg_latency_ms or 0.0), 2),
        "min_latency_ms": round(float(row.min_latency_ms or 0.0), 2),
        "max_latency_ms": round(float(row.max_latency_ms or 0.0), 2),
    }


def _pct_delta(curr: float, prev: float) -> Optional[float]:
    if prev == 0:
        return None if curr == 0 else 100.0
    return round(((curr - prev) / prev) * 100.0, 1)


def get_summary_analytics(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> Dict[str, Any]:
    curr = _compute_period_kpis(db, workspace_id, window.start, window.end, inclusive_end=True)
    prev = _compute_period_kpis(db, workspace_id, window.prev_start, window.prev_end, inclusive_end=False)

    pending_reviews = int(
        db.query(func.count(ReviewItem.id))
        .filter(ReviewItem.workspace_id == workspace_id, ReviewItem.status == "pending")
        .scalar()
        or 0
    )
    last_bench = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.workspace_id == workspace_id, BenchmarkRun.status == "completed")
        .order_by(BenchmarkRun.completed_at.desc())
        .first()
    )

    delta_keys = (
        "requests_analyzed",
        "events_total",
        "threats_detected",
        "blocked_count",
        "sanitized_count",
        "review_count",
        "sensitive_data_incidents_prevented",
        "detection_rate_pct",
        "avg_latency_ms",
    )
    deltas = {
        k: {
            "abs": round(float(curr[k]) - float(prev[k]), 2),
            "pct": _pct_delta(float(curr[k]), float(prev[k])),
        }
        for k in delta_keys
    }

    return {
        "has_live_data": curr["events_total"] > 0,
        "period": window.to_dict(),
        **curr,
        "pending_reviews": pending_reviews,
        "previous_period": prev,
        "deltas": deltas,
        "last_benchmark": {
            "id": last_bench.id,
            "completed_at": last_bench.completed_at.isoformat() if last_bench.completed_at else None,
            "f1": last_bench.metrics.get("f1") if last_bench.metrics else None,
            "precision": last_bench.metrics.get("precision") if last_bench.metrics else None,
            "recall": last_bench.metrics.get("recall") if last_bench.metrics else None,
        }
        if last_bench
        else None,
    }


def _bucket_expr(granularity: str):
    unit = "hour" if granularity == "hour" else "day"
    # Force explicit UTC bucketing regardless of PostgreSQL session timezone
    return func.date_trunc(unit, func.timezone("UTC", SecurityEvent.created_at)).cast(DateTime(timezone=False))


def get_timeseries_analytics(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> List[Dict[str, Any]]:
    b_col = _bucket_expr(window.granularity).label("bucket")
    rows = (
        db.query(
            b_col,
            func.count(SecurityEvent.id).label("total"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "ALLOW", 1), else_=0)), 0).label("allow_cnt"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "BLOCK", 1), else_=0)), 0).label("block_cnt"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "SANITIZE", 1), else_=0)), 0).label("sanitize_cnt"),
            func.coalesce(func.sum(case((SecurityEvent.decision == "REVIEW", 1), else_=0)), 0).label("review_cnt"),
            func.coalesce(func.sum(case((SecurityEvent.direction == "input", 1), else_=0)), 0).label("input_cnt"),
            func.coalesce(func.sum(case((SecurityEvent.direction == "output", 1), else_=0)), 0).label("output_cnt"),
            func.coalesce(func.avg(SecurityEvent.latency_ms), 0.0).label("avg_latency_ms"),
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .group_by(b_col)
        .order_by(b_col.asc())
        .all()
    )
    fmt = "%Y-%m-%d %H:00" if window.granularity == "hour" else "%Y-%m-%d"
    series: List[Dict[str, Any]] = []
    for r in rows:
        block_cnt = int(r.block_cnt or 0)
        sanitize_cnt = int(r.sanitize_cnt or 0)
        review_cnt = int(r.review_cnt or 0)
        series.append(
            {
                "date": r.bucket.strftime(fmt),
                "total": int(r.total or 0),
                "threats": block_cnt + sanitize_cnt + review_cnt,
                "ALLOW": int(r.allow_cnt or 0),
                "BLOCK": block_cnt,
                "SANITIZE": sanitize_cnt,
                "REVIEW": review_cnt,
                "input_count": int(r.input_cnt or 0),
                "output_count": int(r.output_cnt or 0),
                "avg_latency_ms": round(float(r.avg_latency_ms or 0.0), 2),
            }
        )
    return series


def get_distribution_analytics(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> Dict[str, Any]:
    cat_rows = (
        db.query(
            SecurityEvent.primary_category,
            func.count(SecurityEvent.id).label("cnt"),
            func.coalesce(func.avg(SecurityEvent.overall_risk_score), 0.0).label("avg_risk"),
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
            SecurityEvent.primary_category != "benign",
        )
        .group_by(SecurityEvent.primary_category)
        .order_by(func.count(SecurityEvent.id).desc())
        .all()
    )
    sev_rows = (
        db.query(SecurityEvent.severity, func.count(SecurityEvent.id).label("cnt"))
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .group_by(SecurityEvent.severity)
        .all()
    )
    dec_rows = (
        db.query(SecurityEvent.decision, func.count(SecurityEvent.id).label("cnt"))
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .group_by(SecurityEvent.decision)
        .all()
    )
    dir_rows = (
        db.query(SecurityEvent.direction, func.count(SecurityEvent.id).label("cnt"))
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .group_by(SecurityEvent.direction)
        .all()
    )
    sev_map = {r.severity: int(r.cnt) for r in sev_rows}
    dec_map = {r.decision: int(r.cnt) for r in dec_rows}
    dir_map = {r.direction: int(r.cnt) for r in dir_rows}

    return {
        "categories": [
            {"name": r.primary_category, "count": int(r.cnt), "avg_risk": round(float(r.avg_risk or 0.0), 1)}
            for r in cat_rows
        ],
        "severities": [{"name": s, "count": sev_map.get(s, 0)} for s in ("low", "medium", "high", "critical")],
        "decisions": [{"name": d, "count": dec_map.get(d, 0)} for d in ("ALLOW", "SANITIZE", "REVIEW", "BLOCK")],
        "directions": [{"name": d, "count": dir_map.get(d, 0)} for d in ("input", "output", "chat")],
    }


def get_activity_patterns(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> Dict[str, Any]:
    utc_ts = func.timezone("UTC", SecurityEvent.created_at)
    hour_col = func.extract("hour", utc_ts).label("hr")
    dow_col = func.extract("dow", utc_ts).label("dow")  # 0=Sun..6=Sat in PostgreSQL UTC

    hr_rows = (
        db.query(
            hour_col,
            func.count(SecurityEvent.id).label("total"),
            func.coalesce(func.sum(case((SecurityEvent.decision != "ALLOW", 1), else_=0)), 0).label("threats"),
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .group_by(hour_col)
        .all()
    )
    dow_rows = (
        db.query(
            dow_col,
            func.count(SecurityEvent.id).label("total"),
            func.coalesce(func.sum(case((SecurityEvent.decision != "ALLOW", 1), else_=0)), 0).label("threats"),
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
        )
        .group_by(dow_col)
        .all()
    )
    hr_map = {int(r.hr): (int(r.total), int(r.threats)) for r in hr_rows}
    dow_map = {int(r.dow): (int(r.total), int(r.threats)) for r in dow_rows}

    dow_labels = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
    hourly = [
        {"hour": f"{h:02d}:00", "total": hr_map.get(h, (0, 0))[0], "threats": hr_map.get(h, (0, 0))[1]}
        for h in range(24)
    ]
    # Reorder Mon..Sun for business readability
    order = (1, 2, 3, 4, 5, 6, 0)
    daily = [
        {"day": dow_labels[d], "total": dow_map.get(d, (0, 0))[0], "threats": dow_map.get(d, (0, 0))[1]}
        for d in order
    ]
    return {"hourly": hourly, "daily": daily, "timezone": "UTC"}


def get_category_trends(
    db: Session,
    workspace_id: str,
    window: DateWindow,
) -> Dict[str, Any]:
    b_col = _bucket_expr(window.granularity).label("bucket")
    rows = (
        db.query(
            b_col,
            SecurityEvent.primary_category,
            func.count(SecurityEvent.id).label("cnt"),
        )
        .filter(
            SecurityEvent.workspace_id == workspace_id,
            SecurityEvent.created_at >= window.start,
            SecurityEvent.created_at <= window.end,
            SecurityEvent.decision != "ALLOW",
            SecurityEvent.primary_category != "benign",
        )
        .group_by(b_col, SecurityEvent.primary_category)
        .order_by(b_col.asc())
        .all()
    )
    fmt = "%Y-%m-%d %H:00" if window.granularity == "hour" else "%Y-%m-%d"
    cat_totals: Dict[str, int] = defaultdict(int)
    buckets: Dict[str, Dict[str, int]] = defaultdict(dict)
    for r in rows:
        key = r.bucket.strftime(fmt)
        cnt = int(r.cnt or 0)
        buckets[key][r.primary_category] = cnt
        cat_totals[r.primary_category] += cnt

    top_categories = [k for k, _ in sorted(cat_totals.items(), key=lambda x: x[1], reverse=True)[:5]]
    series: List[Dict[str, Any]] = []
    for day_key in sorted(buckets.keys()):
        point: Dict[str, Any] = {"date": day_key}
        for cat in top_categories:
            point[cat] = buckets[day_key].get(cat, 0)
        series.append(point)
    return {"categories": top_categories, "series": series}


def get_benchmark_trends(
    db: Session,
    workspace_id: str,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    runs = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.workspace_id == workspace_id, BenchmarkRun.status == "completed")
        .order_by(BenchmarkRun.completed_at.desc())
        .limit(max(1, min(100, limit)))
        .all()
    )
    ds_ids = {r.dataset_id for r in runs}
    ds_map = (
        {d.id: d.name for d in db.query(BenchmarkDataset).filter(BenchmarkDataset.id.in_(ds_ids)).all()}
        if ds_ids
        else {}
    )
    items: List[Dict[str, Any]] = []
    for r in reversed(runs):
        m = r.metrics or {}
        items.append(
            {
                "id": r.id,
                "date": r.completed_at.strftime("%Y-%m-%d %H:%M") if r.completed_at else r.created_at.strftime("%Y-%m-%d"),
                "dataset_name": ds_map.get(r.dataset_id, "Dataset"),
                "engine_version": r.engine_version,
                "total_cases": r.total_cases,
                "passed_cases": r.passed_cases,
                "failed_cases": r.failed_cases,
                "precision": round(float(m.get("precision", 0.0)) * 100, 1),
                "recall": round(float(m.get("recall", 0.0)) * 100, 1),
                "f1": round(float(m.get("f1", 0.0)) * 100, 1),
                "fpr": round(float(m.get("fpr", m.get("false_positive_rate", 0.0))) * 100, 1),
            }
        )
    return items
