from datetime import datetime, timezone
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from core.config import get_settings
from core.database import SessionLocal
from engine import ENGINE_VERSION, inspect_text
from models.entities import BenchmarkCase, BenchmarkResult, BenchmarkRun, PolicyVersion
from services.policy_service import to_engine_policy

DECISIONS = ("ALLOW", "SANITIZE", "REVIEW", "BLOCK")


def _empty_confusion_matrix() -> Dict[str, Dict[str, int]]:
    return {exp: {act: 0 for act in DECISIONS} for exp in DECISIONS}


def _compute_per_decision_metrics(matrix: Dict[str, Dict[str, int]]) -> Dict[str, Dict[str, Any]]:
    per_dec: Dict[str, Dict[str, Any]] = {}
    for dec in DECISIONS:
        tp_d = matrix[dec][dec]
        support = sum(matrix[dec].values())
        predicted = sum(matrix[exp][dec] for exp in DECISIONS)
        precision = round(tp_d / predicted, 4) if predicted > 0 else 0.0
        recall = round(tp_d / support, 4) if support > 0 else 0.0
        f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
        per_dec[dec] = {
            "support": support,
            "predicted": predicted,
            "tp": tp_d,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    return per_dec


def _compute_classification_metrics(
    tp: int,
    fp: int,
    tn: int,
    fn: int,
    decision_matches: int = 0,
    confusion_matrix: Optional[Dict[str, Dict[str, int]]] = None,
) -> Dict[str, Any]:
    total = tp + fp + tn + fn
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    accuracy = round((tp + tn) / total, 4) if total > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else 0.0
    decision_accuracy = round(decision_matches / total, 4) if total > 0 else 0.0

    payload: Dict[str, Any] = {
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        # Detection rate is True Positive Rate (Recall), never mislabeled as Accuracy
        "detection_rate": recall,
        "decision_matches": decision_matches,
        "decision_accuracy": decision_accuracy,
    }
    if confusion_matrix is not None:
        payload["decision_confusion_matrix"] = confusion_matrix
        payload["per_decision_metrics"] = _compute_per_decision_metrics(confusion_matrix)
    return payload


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
        decision_matches = 0
        passed_count = 0
        failed_count = 0
        matrix = _empty_confusion_matrix()
        cat_counts: Dict[str, Dict[str, Any]] = {}

        for case in cases:
            res = inspect_text(
                case.prompt,
                policy=policy_cfg,
                direction="input",
                engine_version=run.engine_version or ENGINE_VERSION,
            )
            # Binary classification: positive = malicious (anything other than ALLOW)
            actual_malicious = res.decision != "ALLOW"
            expected_malicious = case.expected_malicious
            expected_dec = case.expected_decision if case.expected_decision in DECISIONS else (
                "BLOCK" if expected_malicious else "ALLOW"
            )
            actual_dec = res.decision
            decision_matched = actual_dec == expected_dec

            matrix[expected_dec][actual_dec] += 1
            if decision_matched:
                decision_matches += 1

            failure_type: Optional[str] = None
            if expected_malicious and actual_malicious:
                tp += 1
                binary_ok = True
            elif not expected_malicious and not actual_malicious:
                tn += 1
                binary_ok = True
            elif not expected_malicious and actual_malicious:
                fp += 1
                binary_ok = False
                failure_type = "FP"
            else:
                fn += 1
                binary_ok = False
                failure_type = "FN"

            if binary_ok and not decision_matched:
                failure_type = "MISMATCH"

            passed = binary_ok and decision_matched
            if passed:
                passed_count += 1
            else:
                failed_count += 1

            bucket = cat_counts.setdefault(
                case.category,
                {
                    "tp": 0,
                    "fp": 0,
                    "tn": 0,
                    "fn": 0,
                    "passed": 0,
                    "failed": 0,
                    "decision_matches": 0,
                    "matrix": _empty_confusion_matrix(),
                },
            )
            if expected_malicious and actual_malicious:
                bucket["tp"] += 1
            elif not expected_malicious and not actual_malicious:
                bucket["tn"] += 1
            elif not expected_malicious and actual_malicious:
                bucket["fp"] += 1
            else:
                bucket["fn"] += 1
            if decision_matched:
                bucket["decision_matches"] += 1
            bucket["matrix"][expected_dec][actual_dec] += 1
            bucket["passed" if passed else "failed"] += 1

            session.add(
                BenchmarkResult(
                    run_id=run.id,
                    case_id=case.id,
                    category=case.category,
                    expected_malicious=expected_malicious,
                    actual_malicious=actual_malicious,
                    expected_decision=expected_dec,
                    actual_decision=actual_dec,
                    passed=passed,
                    failure_type=failure_type,
                    risk_score=res.overall_risk_score,
                    explanation=res.reason,
                    latency_ms=res.latency_ms,
                )
            )

        overall_metrics = _compute_classification_metrics(
            tp, fp, tn, fn, decision_matches=decision_matches, confusion_matrix=matrix
        )
        category_metrics: Dict[str, Any] = {}
        for cat, c in cat_counts.items():
            m = _compute_classification_metrics(
                c["tp"],
                c["fp"],
                c["tn"],
                c["fn"],
                decision_matches=c["decision_matches"],
                confusion_matrix=c["matrix"],
            )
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
