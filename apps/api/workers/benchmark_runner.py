"""Durable PostgreSQL-backed benchmark worker with atomic claiming, leases, retries, and stale-job recovery."""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from core.database import SessionLocal
from core.logging import get_logger
from engine import ENGINE_VERSION, inspect_text
from models.entities import BenchmarkCase, BenchmarkResult, BenchmarkRun, PolicyVersion
from services.policy_service import record_audit, to_engine_policy

logger = get_logger("llm_guard.benchmark_worker")

DECISIONS = ("ALLOW", "SANITIZE", "REVIEW", "BLOCK")
DEFAULT_LEASE_SECONDS = 300
DEFAULT_RETRY_BACKOFF_SECONDS = 15


def _worker_name() -> str:
    host = socket.gethostname()[:24]
    return f"{host}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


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
        "detection_rate": recall,
        "decision_matches": decision_matches,
        "decision_accuracy": decision_accuracy,
    }
    if confusion_matrix is not None:
        payload["decision_confusion_matrix"] = confusion_matrix
        payload["per_decision_metrics"] = _compute_per_decision_metrics(confusion_matrix)
    return payload


class _LeaseHeartbeat:
    """Periodically renews a running BenchmarkRun lease while the owning worker is alive."""

    def __init__(
        self,
        run_id: str,
        worker_id: str,
        attempt: int,
        interval_seconds: float,
    ) -> None:
        self.run_id = run_id
        self.worker_id = worker_id
        self.attempt = attempt
        self.interval_seconds = max(0.05, interval_seconds)
        self.lost_lease = threading.Event()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run,
            name=f"lg-lease-{self.run_id[:8]}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            hb_session = SessionLocal()
            try:
                now = datetime.now(timezone.utc)
                updated = (
                    hb_session.query(BenchmarkRun)
                    .filter(
                        BenchmarkRun.id == self.run_id,
                        BenchmarkRun.status == "running",
                        BenchmarkRun.worker_id == self.worker_id,
                        BenchmarkRun.attempts == self.attempt,
                    )
                    .update({"locked_at": now}, synchronize_session=False)
                )
                hb_session.commit()
                if updated == 0:
                    logger.warning(
                        "Benchmark lease lost during heartbeat (run=%s worker=%s attempt=%s)",
                        self.run_id,
                        self.worker_id,
                        self.attempt,
                    )
                    self.lost_lease.set()
                    return
            except Exception as exc:
                hb_session.rollback()
                logger.error(
                    "Benchmark lease heartbeat error (run=%s): %s",
                    self.run_id,
                    type(exc).__name__,
                )
            finally:
                hb_session.close()


def _renew_lease_once(session: Session, run_id: str, worker_id: str, attempt: int) -> bool:
    """Synchronous lease-ownership check & renewal helper for deterministic verification."""
    now = datetime.now(timezone.utc)
    updated = (
        session.query(BenchmarkRun)
        .filter(
            BenchmarkRun.id == run_id,
            BenchmarkRun.status == "running",
            BenchmarkRun.worker_id == worker_id,
            BenchmarkRun.attempts == attempt,
        )
        .update({"locked_at": now}, synchronize_session=False)
    )
    session.commit()
    return updated == 1


def recover_stale_runs(
    db: Optional[Session] = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> int:
    """Re-queue running jobs whose worker lease expired (or is NULL/legacy), or mark failed once max_attempts is reached."""
    owns_session = db is None
    session = db or SessionLocal()
    recovered = 0
    try:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=lease_seconds)
        stale_runs = (
            session.query(BenchmarkRun)
            .filter(
                BenchmarkRun.status == "running",
                or_(
                    BenchmarkRun.locked_at.is_(None),
                    BenchmarkRun.worker_id.is_(None),
                    BenchmarkRun.locked_at < cutoff,
                ),
            )
            .with_for_update(skip_locked=True)
            .all()
        )
        for run in stale_runs:
            reason = (
                "legacy_null_lease"
                if (run.locked_at is None or run.worker_id is None)
                else "stale_lease_expired"
            )
            if (run.attempts or 0) >= (run.max_attempts or 3):
                run.status = "failed"
                run.error_message = "lease_expired_max_attempts"
                run.worker_id = None
                run.locked_at = None
                run.completed_at = now
                record_audit(
                    session,
                    run.workspace_id,
                    None,
                    "benchmark_worker",
                    "benchmark.failed",
                    "benchmark_run",
                    run.id,
                    {"reason": f"{reason}_max_attempts", "attempts": run.attempts},
                )
            else:
                run.status = "queued"
                run.worker_id = None
                run.locked_at = None
                run.available_at = now
                record_audit(
                    session,
                    run.workspace_id,
                    None,
                    "benchmark_worker",
                    "benchmark.requeued",
                    "benchmark_run",
                    run.id,
                    {"reason": reason, "attempts": run.attempts},
                )
            recovered += 1
        if recovered:
            session.commit()
        return recovered
    except Exception as exc:
        session.rollback()
        logger.error("Stale benchmark recovery failed: %s", type(exc).__name__)
        return 0
    finally:
        if owns_session:
            session.close()


def claim_next_benchmark_run(
    db: Optional[Session] = None,
    worker_id: Optional[str] = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> Optional[str]:
    """Atomically claim one eligible queued (or expired/NULL-lease running) BenchmarkRun."""
    owns_session = db is None
    session = db or SessionLocal()
    wid = worker_id or _worker_name()
    try:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=lease_seconds)
        run = (
            session.query(BenchmarkRun)
            .filter(
                or_(
                    and_(BenchmarkRun.status == "queued", BenchmarkRun.available_at <= now),
                    and_(
                        BenchmarkRun.status == "running",
                        or_(
                            BenchmarkRun.locked_at.is_(None),
                            BenchmarkRun.worker_id.is_(None),
                            BenchmarkRun.locked_at < cutoff,
                        ),
                        BenchmarkRun.attempts < BenchmarkRun.max_attempts,
                    ),
                )
            )
            .order_by(BenchmarkRun.available_at.asc(), BenchmarkRun.created_at.asc())
            .with_for_update(skip_locked=True)
            .first()
        )
        if not run:
            return None

        run.status = "running"
        run.worker_id = wid
        run.locked_at = now
        run.started_at = run.started_at or now
        run.attempts = (run.attempts or 0) + 1
        run_id = run.id
        session.commit()
        return run_id
    except Exception as exc:
        session.rollback()
        logger.error("Benchmark run claim failed: %s", type(exc).__name__)
        return None
    finally:
        if owns_session:
            session.close()


def execute_benchmark_run(
    run_id: str,
    db: Optional[Session] = None,
    worker_id: Optional[str] = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    heartbeat_interval_seconds: Optional[float] = None,
) -> None:
    """
    Executes a queued BenchmarkRun in dry-run mode (zero LLM calls),
    using atomic PostgreSQL claiming, lease heartbeat renewal, strict
    worker/attempt ownership verification on commit, idempotent result
    replacement, bounded retries, safe error codes, and audit logging.
    """
    owns_session = db is None
    session = db or SessionLocal()
    wid = worker_id or _worker_name()
    claimed_attempt: Optional[int] = None
    heartbeat: Optional[_LeaseHeartbeat] = None
    try:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=lease_seconds)
        run = (
            session.query(BenchmarkRun)
            .filter(BenchmarkRun.id == run_id)
            .with_for_update(skip_locked=True)
            .first()
        )
        if not run:
            return
        if run.status in ("completed", "failed"):
            return
        if (
            run.status == "running"
            and run.worker_id
            and run.worker_id != wid
            and run.locked_at is not None
            and run.locked_at >= cutoff
        ):
            # Actively leased by another worker — never duplicate execution
            return

        if run.status == "queued" or run.worker_id != wid:
            run.status = "running"
            run.worker_id = wid
            run.locked_at = now
            run.started_at = run.started_at or now
            run.attempts = (run.attempts or 0) + 1
            session.commit()
        else:
            # Always refresh lease timestamp at execution start (even when already owned by this worker)
            # without incrementing attempts, so a pause between claim and execute cannot shorten the lease.
            run.locked_at = now
            session.commit()
        claimed_attempt = int(run.attempts or 1)
        dataset_id = run.dataset_id
        policy_version_id = run.policy_version_id
        engine_version = run.engine_version or ENGINE_VERSION

        # Release any read lock before slow CPU inspection and start lease heartbeat renewal
        session.commit()
        hb_interval = (
            heartbeat_interval_seconds
            if heartbeat_interval_seconds is not None
            else max(1.0, lease_seconds / 3.0)
        )
        if owns_session or heartbeat_interval_seconds is not None:
            heartbeat = _LeaseHeartbeat(run_id, wid, claimed_attempt, hb_interval)
            heartbeat.start()

        cases = (
            session.query(BenchmarkCase)
            .filter(BenchmarkCase.dataset_id == dataset_id)
            .order_by(BenchmarkCase.case_code.asc())
            .all()
        )
        pv = (
            session.query(PolicyVersion).filter(PolicyVersion.id == policy_version_id).first()
            if policy_version_id
            else None
        )
        policy_cfg = to_engine_policy(pv)

        tp = fp = tn = fn = 0
        decision_matches = 0
        passed_count = 0
        failed_count = 0
        matrix = _empty_confusion_matrix()
        cat_counts: Dict[str, Dict[str, Any]] = {}
        computed_results: list[BenchmarkResult] = []

        for case in cases:
            if heartbeat is not None and heartbeat.lost_lease.is_set():
                logger.warning(
                    "Aborting benchmark run %s: lease ownership lost before completion (worker=%s attempt=%s)",
                    run_id,
                    wid,
                    claimed_attempt,
                )
                return

            res = inspect_text(
                case.prompt,
                policy=policy_cfg,
                direction="input",
                engine_version=engine_version,
                enable_translation=False,
            )
            actual_malicious = res.decision != "ALLOW"
            expected_malicious = case.expected_malicious
            expected_dec = (
                case.expected_decision
                if case.expected_decision in DECISIONS
                else ("BLOCK" if expected_malicious else "ALLOW")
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

            computed_results.append(
                BenchmarkResult(
                    run_id=run_id,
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

        # Acquire row lock and STRICTLY verify worker_id + attempt + running status before mutating results
        locked_run = (
            session.query(BenchmarkRun)
            .filter(
                BenchmarkRun.id == run_id,
                BenchmarkRun.status == "running",
                BenchmarkRun.worker_id == wid,
                BenchmarkRun.attempts == claimed_attempt,
            )
            .with_for_update()
            .first()
        )
        if not locked_run:
            session.rollback()
            logger.warning(
                "Skipping benchmark finalization for %s: ownership changed (worker=%s attempt=%s)",
                run_id,
                wid,
                claimed_attempt,
            )
            return

        # Atomic idempotent result replacement + completion inside the locked transaction
        session.query(BenchmarkResult).filter(BenchmarkResult.run_id == locked_run.id).delete()
        for row_obj in computed_results:
            session.add(row_obj)

        completed_at = datetime.now(timezone.utc)
        locked_run.total_cases = len(cases)
        locked_run.processed_cases = len(cases)
        locked_run.passed_cases = passed_count
        locked_run.failed_cases = failed_count
        locked_run.metrics = overall_metrics
        locked_run.category_metrics = category_metrics
        locked_run.error_message = None
        locked_run.status = "completed"
        locked_run.locked_at = None
        locked_run.worker_id = None
        locked_run.completed_at = completed_at
        record_audit(
            session,
            locked_run.workspace_id,
            locked_run.triggered_by_user_id,
            "benchmark_worker",
            "benchmark.completed",
            "benchmark_run",
            locked_run.id,
            {
                "total_cases": len(cases),
                "passed": passed_count,
                "failed": failed_count,
                "attempts": locked_run.attempts,
            },
        )
        session.commit()
    except Exception as exc:
        session.rollback()
        logger.error("Benchmark run %s failed (worker=%s attempt=%s): %s", run_id, wid, claimed_attempt, type(exc).__name__)
        # Re-acquire row lock and verify lease ownership + attempt identity before mutating state
        run = (
            session.query(BenchmarkRun)
            .filter(BenchmarkRun.id == run_id)
            .with_for_update(skip_locked=True)
            .first()
        )
        if (
            run
            and run.status == "running"
            and run.worker_id == wid
            and (claimed_attempt is None or run.attempts == claimed_attempt)
        ):
            now_err = datetime.now(timezone.utc)
            run.error_message = "benchmark_execution_failed"
            run.locked_at = None
            run.worker_id = None
            if (run.attempts or 0) < (run.max_attempts or 3):
                backoff = DEFAULT_RETRY_BACKOFF_SECONDS * max(1, run.attempts or 1)
                run.status = "queued"
                run.available_at = now_err + timedelta(seconds=backoff)
                record_audit(
                    session,
                    run.workspace_id,
                    None,
                    "benchmark_worker",
                    "benchmark.retry_scheduled",
                    "benchmark_run",
                    run.id,
                    {"attempts": run.attempts, "backoff_seconds": backoff, "error_code": "benchmark_execution_failed"},
                )
            else:
                run.status = "failed"
                run.completed_at = now_err
                record_audit(
                    session,
                    run.workspace_id,
                    None,
                    "benchmark_worker",
                    "benchmark.failed",
                    "benchmark_run",
                    run.id,
                    {"attempts": run.attempts, "error_code": "benchmark_execution_failed"},
                )
            session.commit()
    finally:
        if heartbeat is not None:
            heartbeat.stop()
        if owns_session:
            session.close()


class BenchmarkWorkerLoop:
    """Background daemon polling PostgreSQL for durable queued/stale benchmark runs."""

    def __init__(self, poll_interval_seconds: float = 2.0) -> None:
        self.poll_interval_seconds = poll_interval_seconds
        self.worker_id = _worker_name()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_forever,
            name="lg-benchmark-worker",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def _run_forever(self) -> None:
        logger.info("Durable benchmark worker started (%s)", self.worker_id)
        last_recovery = 0.0
        recovery_interval = 30.0
        while not self._stop_event.is_set():
            now_mono = time.monotonic()
            if now_mono - last_recovery >= recovery_interval:
                try:
                    recovered = recover_stale_runs()
                    if recovered:
                        logger.info("Recovered %s stale benchmark run(s)", recovered)
                except Exception as exc:
                    logger.error("Stale benchmark recovery error: %s", type(exc).__name__)
                last_recovery = now_mono
            try:
                run_id = claim_next_benchmark_run(worker_id=self.worker_id)
                if run_id:
                    execute_benchmark_run(run_id, worker_id=self.worker_id)
                    continue
            except Exception as exc:
                logger.error("Benchmark worker poll error: %s", type(exc).__name__)
            self._stop_event.wait(self.poll_interval_seconds)
        logger.info("Durable benchmark worker stopped (%s)", self.worker_id)


if __name__ == "__main__":
    worker = BenchmarkWorkerLoop(poll_interval_seconds=2.0)
    worker.start()
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        worker.stop()
