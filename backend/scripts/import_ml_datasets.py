"""Reusable, idempotent batch CSV/JSON import pipeline for ML datasets into Supabase."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

# Allow running directly as `python scripts/import_ml_datasets.py` from `backend/`
_BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from app.core.logging import get_logger  # noqa: E402
from app.database.connection import SessionLocal, init_db  # noqa: E402
from app.database.models import (  # noqa: E402
    BrandRegistry,
    DatasetImportHistory,
    MerchantRegistry,
    VpaIntelligenceRecord,
)

logger = get_logger(__name__)
_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")


def _upsert_batch(db: Session, model_cls: Any, rows: List[Dict[str, Any]], conflict_col: str) -> None:
    if not rows:
        return
    dialect = db.bind.dialect.name if db.bind is not None else "sqlite"
    if dialect == "postgresql":
        stmt = pg_insert(model_cls).values(rows)
        update_cols = {
            c.name: getattr(stmt.excluded, c.name)
            for c in model_cls.__table__.columns
            if c.name not in ("id", conflict_col, "created_at")
        }
        stmt = stmt.on_conflict_do_update(index_elements=[conflict_col], set_=update_cols)
    else:
        stmt = sqlite_insert(model_cls).values(rows)
        update_cols = {
            c.name: getattr(stmt.excluded, c.name)
            for c in model_cls.__table__.columns
            if c.name not in ("id", conflict_col, "created_at")
        }
        stmt = stmt.on_conflict_do_update(index_elements=[conflict_col], set_=update_cols)
    db.execute(stmt)


def import_brands_json(
    db: Session,
    json_path: Path,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Import brand seed aliases into brand_registry."""
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    categories = payload.get("categories", {})
    dedup: Dict[str, Dict[str, Any]] = {}
    duplicates = 0
    total = 0

    for category, aliases in categories.items():
        if not isinstance(aliases, list):
            continue
        for alias in aliases:
            total += 1
            key = str(alias).strip().lower()
            if not key:
                continue
            if key in dedup:
                duplicates += 1
                continue
            dedup[key] = {
                "brand_key": key,
                "official_name": key,
                "category": str(category),
                "source": json_path.name,
                "is_verified_source": False,
            }

    rows = list(dedup.values())
    if not dry_run and rows:
        _upsert_batch(db, BrandRegistry, rows, "brand_key")
        db.add(
            DatasetImportHistory(
                import_id=f"IMP-{uuid.uuid4().hex[:8].upper()}",
                dataset_name=json_path.name,
                dataset_type="brand_json",
                source=json_path.name,
                total_rows=total,
                imported_rows=len(rows),
                rejected_rows=0,
                duplicate_rows=duplicates,
                status="COMPLETED",
                last_processed_row=total,
                completed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    return {
        "dataset": json_path.name,
        "dry_run": dry_run,
        "total": total,
        "imported": len(rows),
        "duplicates": duplicates,
    }


def import_merchants_json(
    db: Session,
    json_path: Path,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Import official and representative merchant VPAs into merchant_registry."""
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    verified_entries = payload.get("verified_public_official_vpas", [])
    rep_entries = payload.get("representative_brand_merchants", [])

    dedup: Dict[str, Dict[str, Any]] = {}
    rejected = 0
    total = 0

    for entry, is_verified in [
        *[(e, True) for e in verified_entries],
        *[(e, False) for e in rep_entries],
    ]:
        total += 1
        vpa = (entry.get("vpa") or "").strip().lower()
        brand = (entry.get("brand") or "").strip().lower()
        if not vpa or not brand or not _UPI_VPA_RE.match(vpa):
            rejected += 1
            continue
        dedup[vpa] = {
            "vpa": vpa,
            "brand_key": brand,
            "payee_name": (entry.get("payee_name") or brand)[:255],
            "mcc": str(entry.get("mcc"))[:8] if entry.get("mcc") else None,
            "category": str(entry.get("category") or "merchant")[:64],
            "source": json_path.name,
            "source_verified": is_verified,
        }

    rows = list(dedup.values())
    if not dry_run and rows:
        _upsert_batch(db, MerchantRegistry, rows, "vpa")
        db.add(
            DatasetImportHistory(
                import_id=f"IMP-{uuid.uuid4().hex[:8].upper()}",
                dataset_name=json_path.name,
                dataset_type="merchant_json",
                source=json_path.name,
                total_rows=total,
                imported_rows=len(rows),
                rejected_rows=rejected,
                duplicate_rows=total - rejected - len(rows),
                status="COMPLETED",
                last_processed_row=total,
                completed_at=datetime.now(timezone.utc),
            )
        )
        db.commit()

    return {
        "dataset": json_path.name,
        "dry_run": dry_run,
        "total": total,
        "imported": len(rows),
        "rejected": rejected,
    }


def import_vpa_csv_in_batches(
    db: Session,
    csv_path: Path,
    batch_size: int = 1000,
    dry_run: bool = False,
    resume_from: int = 0,
    max_rows: Optional[int] = None,
) -> Dict[str, Any]:
    """Stream-import synthetic VPA dataset in batches into vpa_intelligence_records.

    Never marks synthetic dataset VPAs as source_verified=True.
    """
    import_id = f"IMP-{uuid.uuid4().hex[:8].upper()}"
    history: Optional[DatasetImportHistory] = None
    if not dry_run:
        history = DatasetImportHistory(
            import_id=import_id,
            dataset_name=csv_path.name,
            dataset_type="vpa_csv",
            source=csv_path.name,
            status="RUNNING",
            last_processed_row=resume_from,
        )
        db.add(history)
        db.commit()

    total = 0
    imported = 0
    rejected = 0
    duplicates = 0
    conflicting = 0
    seen_batch: Dict[str, Dict[str, Any]] = {}
    seen_labels: Dict[str, str] = {}

    def _flush() -> None:
        nonlocal imported
        if not seen_batch:
            return
        rows = list(seen_batch.values())
        if not dry_run:
            _upsert_batch(db, VpaIntelligenceRecord, rows, "vpa")
            if history is not None:
                history.last_processed_row = total
                history.imported_rows = imported + len(rows)
                history.rejected_rows = rejected
                history.duplicate_rows = duplicates
                history.conflicting_rows = conflicting
            db.commit()
        imported += len(rows)
        seen_batch.clear()

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row_idx, row in enumerate(reader, start=1):
            if row_idx <= resume_from:
                continue
            if max_rows is not None and total >= max_rows:
                break

            total += 1
            raw_vpa = (row.get("receiver_vpa") or "").strip()
            raw_label = (row.get("label") or "").strip()
            scenario = (row.get("scenario") or "synthetic").strip()

            if not raw_vpa or not raw_label or not _UPI_VPA_RE.match(raw_vpa.lower()):
                rejected += 1
                continue

            vpa_norm = raw_vpa.lower()
            if vpa_norm in seen_labels:
                duplicates += 1
                if seen_labels[vpa_norm] != raw_label:
                    conflicting += 1
                    classification = "SUSPICIOUS"
                else:
                    continue
            else:
                seen_labels[vpa_norm] = raw_label
                classification = "SUSPICIOUS" if raw_label == "1" else "UNKNOWN"

            seen_batch[vpa_norm] = {
                "vpa": vpa_norm,
                "classification": classification,
                "source": f"ml_dataset:{csv_path.name}",
                "source_verified": False,
                "notes": f"scenario={scenario};synthetic_label={raw_label}",
            }

            if len(seen_batch) >= batch_size:
                _flush()

    _flush()

    if not dry_run and history is not None:
        history.total_rows = total
        history.imported_rows = imported
        history.rejected_rows = rejected
        history.duplicate_rows = duplicates
        history.conflicting_rows = conflicting
        history.status = "COMPLETED"
        history.completed_at = datetime.now(timezone.utc)
        db.commit()

    return {
        "import_id": import_id,
        "dataset": csv_path.name,
        "dry_run": dry_run,
        "total_processed": total,
        "imported_unique_vpas": imported,
        "rejected": rejected,
        "duplicates": duplicates,
        "conflicting": conflicting,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Import ML datasets into Supabase PostgreSQL")
    parser.add_argument("--dry-run", action="store_true", help="Validate without writing to DB")
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--resume-from", type=int, default=0)
    parser.add_argument("--limit", type=int, default=None, help="Optional row limit for CSV")
    args = parser.parse_args()

    init_db()
    datasets_dir = _BACKEND_DIR / "ml" / "datasets"
    db = SessionLocal()
    try:
        b_res = import_brands_json(db, datasets_dir / "top_10k_brands.json", dry_run=args.dry_run)
        m_res = import_merchants_json(
            db, datasets_dir / "official_merchant_vpas.json", dry_run=args.dry_run
        )
        v_res = import_vpa_csv_in_batches(
            db,
            datasets_dir / "synthetic_upi_transactions.csv",
            batch_size=args.batch_size,
            dry_run=args.dry_run,
            resume_from=args.resume_from,
            max_rows=args.limit,
        )
        print(json.dumps({"brands": b_res, "merchants": m_res, "vpas": v_res}, indent=2))
    finally:
        db.close()


if __name__ == "__main__":
    main()
