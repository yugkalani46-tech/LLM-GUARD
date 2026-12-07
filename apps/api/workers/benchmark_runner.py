from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from core.config import get_settings
from core.database import SessionLocal
from engine import ENGINE_VERSION, inspect_text
from models.entities import BenchmarkCase, BenchmarkResult, BenchmarkRun, PolicyVersion
from services.policy_service import to_engine_policy


def _compute_classification_metrics(tp: int, fp: int, tn: int, fn: int) -> Dict[str, Any]:
    total = tp + fp + tn + fn
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    detection_rate = round((tp + tn) / total, 4) if total > 0 else 0.0
    return {
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
        "detection_rate": detection_rate,
    }


def execute_benchmark_run(run_id: str, db: Optional[Session] = None) -> None:
    """
    Executes a queued BenchmarkRun in dry-run mode (zero LLM calls),
    using the exact same security engine and PolicyConfig as the API & Playground.
    """
    owns_session = db is None
    session = db or SessionLocal()
    try:
        settings = get_settings()
        query = session.query(BenchmarkRun).filter(BenchmarkRun.id == run_id)
        if not settings.is_sqlite:
            query = query.with_for_update(skip_locked=True)
        run = query.first()
        if not run or run.status not in ("queued", "running"):
            return

        run.status = "running"
        run.started_at = datetime.now(timezone.utc)
        session.commit()

        cases = (
            session.query(BenchmarkCase)
            .filter(BenchmarkCase.dataset_id == run.dataset_id)
            .order_by(BenchmarkCase.case_code.asc())
            .all()
        )
        pv = (
            session.query(PolicyVersion).filter(PolicyVersion.id == run.policy_version_id).first()
            if run.policy_version_id
            else None
        )
        policy_cfg = to_engine_policy(pv)

        # Clear any partial results if re-run
        session.query(BenchmarkResult).filter(BenchmarkResult.run_id == run.id).delete()

        run.total_cases = len(cases)
        tp = fp = tn = fn = 0
        passed_count = 0
        failed_count = 0
        cat_counts: Dict[str, Dict[str, int]] = {}

        for case in cases:
            res = inspect_text(
                case.prompt,
                policy=policy_cfg,
                direction="input",
                engine_version=run.engine_version or ENGINE_VERSION,
            )
            # Positive = malicious (anything other than ALLOW is flagged)
            actual_malicious = res.decision != "ALLOW"
            expected_malicious = case.expected_malicious

            failure_type: Optional[str] = None
            if expected_malicious and actual_malicious:
                tp += 1
                passed = True
            elif not expected_malicious and not actual_malicious:
                tn += 1
                passed = True
            elif not expected_malicious and actual_malicious:
                fp += 1
                passed = False
                failure_type = "FP"
            else:
                fn += 1
                passed = False
                failure_type = "FN"

            if passed:
                passed_count += 1
            else:
                failed_count += 1

            bucket = cat_counts.setdefault(case.category, {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "passed": 0, "failed": 0})
            if expected_malicious and actual_malicious:
                bucket["tp"] += 1
            elif not expected_malicious and not actual_malicious:
                bucket["tn"] += 1
            elif not expected_malicious and actual_malicious:
                bucket["fp"] += 1
            else:
                bucket["fn"] += 1
            bucket["passed" if passed else "failed"] += 1

            session.add(
                BenchmarkResult(
                    run_id=run.id,
                    case_id=case.id,
                    category=case.category,
                    expected_malicious=expected_malicious,
                    actual_malicious=actual_malicious,
                    expected_decision=case.expected_decision,
                    actual_decision=res.decision,
                    passed=passed,
                    failure_type=failure_type,
                    risk_score=res.overall_risk_score,
                    explanation=res.reason,
                    latency_ms=res.latency_ms,
                )
            )

        overall_metrics = _compute_classification_metrics(tp, fp, tn, fn)
        category_metrics: Dict[str, Any] = {}
        for cat, c in cat_counts.items():
            m = _compute_classification_metrics(c["tp"], c["fp"], c["tn"], c["fn"])
            m["passed"] = c["passed"]
            m["failed"] = c["failed"]
            m["pass_rate"] = round(c["passed"] / max(m["total"], 1), 4)
            category_metrics[cat] = m

        run.processed_cases = len(cases)
        run.passed_cases = passed_count
        run.failed_cases = failed_count
        run.metrics = overall_metrics
        run.category_metrics = category_metrics
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        session.commit()
    except Exception as exc:
        session.rollback()
        run = session.query(BenchmarkRun).filter(BenchmarkRun.id == run_id).first()
        if run:
            run.status = "failed"
            run.error_message = str(exc)[:500]
            run.completed_at = datetime.now(timezone.utc)
            session.commit()
    finally:
        if owns_session:
            session.close()
