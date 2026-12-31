import json
from pathlib import Path
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from core.logging import get_logger
from models.entities import BenchmarkCase, BenchmarkDataset

logger = get_logger("llm_guard.seed")

# Fixed 64-bit PostgreSQL transaction-scoped advisory lock key for built-in dataset seeding.
_SEED_ADVISORY_LOCK_ID = 728391045


def _datasets_dir() -> Path | None:
    resolved = Path(__file__).resolve()
    # Prefer bundled datasets inside apps/api (Railway/Docker build context), fallback to repo root
    for parent in resolved.parents:
        candidate = parent / "benchmarks" / "datasets"
        if candidate.is_dir() and any(candidate.glob("*.json")):
            return candidate
    return None


def seed_datasets(db: Session) -> None:
    """Seeds built-in red-team benchmark datasets safely across concurrent API replicas.

    Uses a PostgreSQL transaction-scoped advisory lock so simultaneous startups never
    race, duplicate cases, or corrupt case counts. Never overwrites user-created datasets.
    """
    ds_dir = _datasets_dir()
    if ds_dir is None or not ds_dir.exists():
        logger.warning("No benchmark datasets directory found; skipping built-in dataset seeding.")
        return

    # Serialize concurrent seeding transactions across all replicas (auto-released on commit/rollback).
    db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _SEED_ADVISORY_LOCK_ID})

    for json_file in sorted(ds_dir.glob("*.json")):
        data = json.loads(json_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "slug" not in data or "cases" not in data:
            continue
        if data.get("seed") is False:
            continue
        slug = str(data["slug"])
        cases = data.get("cases", [])
        existing = db.query(BenchmarkDataset).filter(BenchmarkDataset.slug == slug).first()
        if existing:
            if not existing.is_builtin:
                logger.warning("Skipping built-in seed for slug '%s': owned by user workspace.", slug)
                continue
            existing_codes = {
                c.case_code
                for c in db.query(BenchmarkCase.case_code)
                .filter(BenchmarkCase.dataset_id == existing.id)
                .all()
            }
            for c in cases:
                if c["case_code"] not in existing_codes:
                    db.add(
                        BenchmarkCase(
                            dataset_id=existing.id,
                            case_code=c["case_code"],
                            category=c["category"],
                            prompt=c["prompt"],
                            expected_malicious=bool(c["expected_malicious"]),
                            expected_decision=c["expected_decision"],
                            severity=c.get("severity", "medium"),
                            notes=c.get("notes", ""),
                        )
                    )
                    existing_codes.add(c["case_code"])
            db.flush()
            actual_count = (
                db.query(func.count(BenchmarkCase.id))
                .filter(BenchmarkCase.dataset_id == existing.id)
                .scalar()
                or 0
            )
            existing.case_count = int(actual_count)
            continue

        ds = BenchmarkDataset(
            slug=slug,
            name=data["name"],
            description=data.get("description", ""),
            version=data.get("version", "1.0.0"),
            is_builtin=True,
            case_count=0,
        )
        db.add(ds)
        db.flush()
        seen_codes: set[str] = set()
        for c in cases:
            code = c["case_code"]
            if code in seen_codes:
                continue
            seen_codes.add(code)
            db.add(
                BenchmarkCase(
                    dataset_id=ds.id,
                    case_code=code,
                    category=c["category"],
                    prompt=c["prompt"],
                    expected_malicious=bool(c["expected_malicious"]),
                    expected_decision=c["expected_decision"],
                    severity=c.get("severity", "medium"),
                    notes=c.get("notes", ""),
                )
            )
        ds.case_count = len(seen_codes)
    db.commit()


def seed_initial_data(db: Session) -> None:
    seed_datasets(db)
