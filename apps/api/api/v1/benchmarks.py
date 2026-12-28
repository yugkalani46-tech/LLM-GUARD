from typing import Optional
from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from core.database import get_db
from core.errors import AppError
from core.logging import get_logger, request_id_ctx
from core.security import AuthContext, require_permission
from engine import ENGINE_VERSION
from models.entities import (
    BenchmarkCase,
    BenchmarkDataset,
    BenchmarkResult,
    BenchmarkRun,
)
from schemas.api import CreateBenchmarkRunRequest
from services.policy_service import record_audit, resolve_active_policy_version

router = APIRouter(prefix="/benchmarks", tags=["Red-Team Benchmarks"])
logger = get_logger("llm_guard.benchmarks_api")

_SAFE_ERROR_CODES = {
    "lease_expired_max_attempts": "Worker lease expired after maximum retry attempts.",
    "benchmark_execution_failed": "Benchmark execution failed. Please retry or contact support with the request ID.",
}


def _safe_error_fields(r: BenchmarkRun) -> tuple[Optional[str], Optional[str]]:
    """Never leak raw Python exceptions, SQL errors, or stack traces from stored error_message."""
    raw = r.error_message
    if not raw and r.status != "failed":
        return None, None
    if raw in _SAFE_ERROR_CODES:
        return raw, _SAFE_ERROR_CODES[raw]
    if raw and "lease expired" in raw.lower():
        return "lease_expired_max_attempts", _SAFE_ERROR_CODES["lease_expired_max_attempts"]
    if r.status == "failed" or raw:
        return "benchmark_execution_failed", _SAFE_ERROR_CODES["benchmark_execution_failed"]
    return None, None


def _serialize_run(r: BenchmarkRun, dataset_name: Optional[str] = None) -> dict:
    err_code, err_msg = _safe_error_fields(r)
    return {
        "id": r.id,
        "dataset_id": r.dataset_id,
        "dataset_name": dataset_name,
        "policy_version_id": r.policy_version_id,
        "engine_version": r.engine_version,
        "status": r.status,
        "total_cases": r.total_cases,
        "processed_cases": r.processed_cases,
        "passed_cases": r.passed_cases,
        "failed_cases": r.failed_cases,
        "metrics": r.metrics,
        "category_metrics": r.category_metrics,
        "error_code": err_code,
        "error_message": err_msg,
        "created_at": r.created_at.isoformat(),
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
    }


@router.get("/datasets")
def list_datasets(
    auth: AuthContext = Depends(require_permission("benchmarks:read")),
    db: Session = Depends(get_db),
):
    datasets = (
        db.query(BenchmarkDataset)
        .filter(
            or_(
                BenchmarkDataset.workspace_id.is_(None),
                BenchmarkDataset.workspace_id == auth.workspace_id,
            )
        )
        .order_by(BenchmarkDataset.case_count.desc())
        .all()
    )
    ds_ids = [d.id for d in datasets]
    cat_map: dict[str, dict[str, int]] = {d_id: {} for d_id in ds_ids}
    if ds_ids:
        rows = (
            db.query(BenchmarkCase.dataset_id, BenchmarkCase.category, func.count(BenchmarkCase.id))
            .filter(BenchmarkCase.dataset_id.in_(ds_ids))
            .group_by(BenchmarkCase.dataset_id, BenchmarkCase.category)
            .all()
        )
        for d_id, cat, cnt in rows:
            cat_map[d_id][cat] = cnt

    items = [
        {
            "id": ds.id,
            "slug": ds.slug,
            "name": ds.name,
            "description": ds.description,
            "version": ds.version,
            "is_builtin": ds.is_builtin,
            "case_count": ds.case_count,
            "category_counts": cat_map.get(ds.id, {}),
        }
        for ds in datasets
    ]
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/runs")
def list_runs(
    auth: AuthContext = Depends(require_permission("benchmarks:read")),
    db: Session = Depends(get_db),
):
    runs = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.workspace_id == auth.workspace_id)
        .order_by(BenchmarkRun.created_at.desc())
        .limit(50)
        .all()
    )
    ds_ids = {r.dataset_id for r in runs}
    ds_map = (
        {d.id: d.name for d in db.query(BenchmarkDataset).filter(BenchmarkDataset.id.in_(ds_ids)).all()}
        if ds_ids
        else {}
    )
    return {
        "items": [_serialize_run(r, ds_map.get(r.dataset_id)) for r in runs],
        "request_id": request_id_ctx.get("-"),
    }


@router.post("/runs", status_code=202)
def create_benchmark_run(
    body: CreateBenchmarkRunRequest,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    auth: AuthContext = Depends(require_permission("benchmarks:run")),
    db: Session = Depends(get_db),
):
    norm_idem: Optional[str] = None
    if idempotency_key is not None:
        cleaned = idempotency_key.strip()
        if len(cleaned) > 128:
            raise AppError(400, "invalid_idempotency_key", "Idempotency-Key must be at most 128 characters.")
        norm_idem = cleaned or None

    if norm_idem:
        lookup_keys = [norm_idem]
        if idempotency_key is not None and idempotency_key != norm_idem:
            lookup_keys.append(idempotency_key)
        existing = (
            db.query(BenchmarkRun)
            .filter(
                BenchmarkRun.workspace_id == auth.workspace_id,
                BenchmarkRun.idempotency_key.in_(lookup_keys),
            )
            .order_by(BenchmarkRun.created_at.asc())
            .first()
        )
        if existing:
            ds_ex = db.query(BenchmarkDataset).filter(BenchmarkDataset.id == existing.dataset_id).first()
            return {"run": _serialize_run(existing, ds_ex.name if ds_ex else None), "request_id": request_id_ctx.get("-")}

    ds = (
        db.query(BenchmarkDataset)
        .filter(
            BenchmarkDataset.id == body.dataset_id,
            or_(
                BenchmarkDataset.workspace_id.is_(None),
                BenchmarkDataset.workspace_id == auth.workspace_id,
            ),
        )
        .first()
    )
    if not ds:
        raise AppError(404, "dataset_not_found", "Benchmark dataset not found.")

    pv = resolve_active_policy_version(db, auth.workspace_id, policy_version_id=body.policy_version_id)
    run = BenchmarkRun(
        workspace_id=auth.workspace_id,
        dataset_id=ds.id,
        policy_version_id=pv.id if pv else None,
        engine_version=ENGINE_VERSION,
        triggered_by_user_id=auth.user_id,
        idempotency_key=norm_idem,
        status="queued",
        total_cases=ds.case_count,
    )
    db.add(run)
    record_audit(
        db, auth.workspace_id, auth.user_id, auth.user_email or "api_key",
        "benchmark.started", "benchmark_run", run.id,
        {"dataset_slug": ds.slug},
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        if norm_idem:
            existing = (
                db.query(BenchmarkRun)
                .filter(
                    BenchmarkRun.workspace_id == auth.workspace_id,
                    BenchmarkRun.idempotency_key == norm_idem,
                )
                .first()
            )
            if existing:
                ds_ex = db.query(BenchmarkDataset).filter(BenchmarkDataset.id == existing.dataset_id).first()
                return {
                    "run": _serialize_run(existing, ds_ex.name if ds_ex else None),
                    "request_id": request_id_ctx.get("-"),
                }
        logger.error("Benchmark run creation conflict for workspace=%s", auth.workspace_id)
        raise AppError(409, "benchmark_conflict", "Unable to create benchmark run due to a conflict.")
    db.refresh(run)

    return {"run": _serialize_run(run, ds.name), "request_id": request_id_ctx.get("-")}


@router.get("/runs/{run_id}")
def get_run(
    run_id: str,
    auth: AuthContext = Depends(require_permission("benchmarks:read")),
    db: Session = Depends(get_db),
):
    run = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.id == run_id, BenchmarkRun.workspace_id == auth.workspace_id)
        .first()
    )
    if not run:
        raise AppError(404, "benchmark_run_not_found", "Benchmark run not found.")
    ds = db.query(BenchmarkDataset).filter(BenchmarkDataset.id == run.dataset_id).first()
    return {"run": _serialize_run(run, ds.name if ds else None), "request_id": request_id_ctx.get("-")}


@router.get("/runs/{run_id}/results")
def get_run_results(
    run_id: str,
    category: Optional[str] = Query(default=None),
    only_failures: bool = Query(default=False),
    failure_type: Optional[str] = Query(default=None),
    auth: AuthContext = Depends(require_permission("benchmarks:read")),
    db: Session = Depends(get_db),
):
    run = (
        db.query(BenchmarkRun)
        .filter(BenchmarkRun.id == run_id, BenchmarkRun.workspace_id == auth.workspace_id)
        .first()
    )
    if not run:
        raise AppError(404, "benchmark_run_not_found", "Benchmark run not found.")

    q = (
        db.query(BenchmarkResult)
        .options(joinedload(BenchmarkResult.case))
        .filter(BenchmarkResult.run_id == run.id)
    )
    if category:
        q = q.filter(BenchmarkResult.category == category)
    if only_failures:
        q = q.filter(BenchmarkResult.passed.is_(False))
    if failure_type in ("FP", "FN", "MISMATCH"):
        q = q.filter(BenchmarkResult.failure_type == failure_type)

    rows = q.all()
    items = []
    for r in rows:
        c = r.case
        items.append({
            "id": r.id,
            "case_code": c.case_code if c else r.case_id,
            "category": r.category,
            "prompt": c.prompt if c else "",
            "expected_malicious": r.expected_malicious,
            "actual_malicious": r.actual_malicious,
            "expected_decision": r.expected_decision,
            "actual_decision": r.actual_decision,
            "passed": r.passed,
            "failure_type": r.failure_type,
            "risk_score": r.risk_score,
            "explanation": r.explanation,
            "latency_ms": r.latency_ms,
        })
    return {"items": items, "request_id": request_id_ctx.get("-")}


@router.get("/compare")
def compare_runs(
    base_run_id: str = Query(...),
    target_run_id: str = Query(...),
    auth: AuthContext = Depends(require_permission("benchmarks:read")),
    db: Session = Depends(get_db),
):
    base = db.query(BenchmarkRun).filter(BenchmarkRun.id == base_run_id, BenchmarkRun.workspace_id == auth.workspace_id).first()
    target = db.query(BenchmarkRun).filter(BenchmarkRun.id == target_run_id, BenchmarkRun.workspace_id == auth.workspace_id).first()
    if not base or not target:
        raise AppError(404, "benchmark_run_not_found", "One or both benchmark runs not found.")

    bm = dict(base.metrics or {})
    tm = dict(target.metrics or {})

    def _derive_missing(run: BenchmarkRun, metrics: dict) -> dict:
        tp, fp, tn, fn = metrics.get("tp"), metrics.get("fp"), metrics.get("tn"), metrics.get("fn")
        if all(isinstance(v, (int, float)) for v in (tp, fp, tn, fn)):
            tot = tp + fp + tn + fn
            if "accuracy" not in metrics and tot > 0:
                metrics["accuracy"] = round((tp + tn) / tot, 4)
            if "false_negative_rate" not in metrics and (tp + fn) > 0:
                metrics["false_negative_rate"] = round(fn / (tp + fn), 4)
        if "decision_accuracy" not in metrics:
            res_rows = (
                db.query(BenchmarkResult.expected_decision, BenchmarkResult.actual_decision)
                .filter(BenchmarkResult.run_id == run.id)
                .all()
            )
            if res_rows:
                exact = sum(1 for r in res_rows if r.expected_decision == r.actual_decision)
                metrics["decision_accuracy"] = round(exact / len(res_rows), 4)
        return metrics

    bm = _derive_missing(base, bm)
    tm = _derive_missing(target, tm)

    deltas: dict[str, float | None] = {}
    for k in (
        "precision",
        "recall",
        "f1",
        "accuracy",
        "decision_accuracy",
        "false_positive_rate",
        "false_negative_rate",
    ):
        bv = bm.get(k)
        tv = tm.get(k)
        deltas[k] = round(tv - bv, 4) if (isinstance(bv, (int, float)) and isinstance(tv, (int, float))) else None

    # Normalize detection_rate delta to compare stored recall on BOTH sides (never mix legacy accuracy with recall)
    br = bm.get("recall")
    tr = tm.get("recall")
    deltas["detection_rate"] = (
        round(tr - br, 4) if (isinstance(br, (int, float)) and isinstance(tr, (int, float))) else None
    )

    return {
        "base": _serialize_run(base),
        "target": _serialize_run(target),
        "deltas": deltas,
        "request_id": request_id_ctx.get("-"),
    }
