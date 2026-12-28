import json
from pathlib import Path
from sqlalchemy.orm import Session

from models.entities import BenchmarkCase, BenchmarkDataset


def _datasets_dir() -> Path | None:
    resolved = Path(__file__).resolve()
    for parent in resolved.parents:
        candidate = parent / "benchmarks" / "datasets"
        if candidate.is_dir():
            return candidate
    return None


def seed_datasets(db: Session) -> None:
    """Seeds built-in red-team benchmark datasets idempotently. Never creates demo users or credentials."""
    ds_dir = _datasets_dir()
    if ds_dir is None or not ds_dir.exists():
        return
    for json_file in sorted(ds_dir.glob("*.json")):
        data = json.loads(json_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "slug" not in data or "cases" not in data:
            continue
        if data.get("seed") is False:
            continue
        slug = data["slug"]
        existing = db.query(BenchmarkDataset).filter(BenchmarkDataset.slug == slug).first()
        cases = data.get("cases", [])
        if existing:
            existing_codes = {
                c.case_code
                for c in db.query(BenchmarkCase).filter(BenchmarkCase.dataset_id == existing.id).all()
            }
            added = 0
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
                    added += 1
            if added:
                existing.case_count = len(cases)
            continue
        ds = BenchmarkDataset(
            slug=slug,
            name=data["name"],
            description=data.get("description", ""),
            version=data.get("version", "1.0.0"),
            is_builtin=True,
            case_count=len(cases),
        )
        db.add(ds)
        db.flush()
        for c in cases:
            db.add(
                BenchmarkCase(
                    dataset_id=ds.id,
                    case_code=c["case_code"],
                    category=c["category"],
                    prompt=c["prompt"],
                    expected_malicious=bool(c["expected_malicious"]),
                    expected_decision=c["expected_decision"],
                    severity=c.get("severity", "medium"),
                    notes=c.get("notes", ""),
                )
            )
    db.commit()


def seed_initial_data(db: Session) -> None:
    seed_datasets(db)
