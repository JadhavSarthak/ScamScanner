"""Phase ML-Integration Step 4: Streaming Dataset Validator for VPA, Brand & Merchant datasets."""

import csv
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Set

_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")


@dataclass
class DatasetValidationReport:
    dataset_name: str
    total_records: int = 0
    valid_records: int = 0
    invalid_records: int = 0
    duplicate_records: int = 0
    missing_values: int = 0
    conflicting_records: int = 0
    unique_valid_identifiers: int = 0
    sample_errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dataset_name": self.dataset_name,
            "total_records": self.total_records,
            "valid_records": self.valid_records,
            "invalid_records": self.invalid_records,
            "duplicate_records": self.duplicate_records,
            "missing_values": self.missing_values,
            "conflicting_records": self.conflicting_records,
            "unique_valid_identifiers": self.unique_valid_identifiers,
            "sample_errors": self.sample_errors[:5],
        }


def validate_vpa_csv_dataset(csv_path: Path) -> DatasetValidationReport:
    """Stream-validate the 100K synthetic UPI transactions CSV for VPA extraction."""
    report = DatasetValidationReport(dataset_name=csv_path.name)
    seen_labels: Dict[str, Set[str]] = {}
    conflicting_vpas: Set[str] = set()

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            report.total_records += 1
            raw_vpa = (row.get("receiver_vpa") or "").strip()
            raw_label = (row.get("label") or "").strip()
            raw_amt = (row.get("amount") or "").strip()

            if not raw_vpa or not raw_label or not raw_amt:
                report.missing_values += 1
                report.invalid_records += 1
                if len(report.sample_errors) < 5:
                    report.sample_errors.append(f"Row {report.total_records}: missing required field")
                continue

            norm_vpa = raw_vpa.lower()
            if not _UPI_VPA_RE.match(norm_vpa):
                report.invalid_records += 1
                if len(report.sample_errors) < 5:
                    report.sample_errors.append(f"Row {report.total_records}: invalid VPA syntax")
                continue

            report.valid_records += 1
            if norm_vpa in seen_labels:
                report.duplicate_records += 1
                seen_labels[norm_vpa].add(raw_label)
                if len(seen_labels[norm_vpa]) > 1:
                    conflicting_vpas.add(norm_vpa)
            else:
                seen_labels[norm_vpa] = {raw_label}

    report.conflicting_records = len(conflicting_vpas)
    report.unique_valid_identifiers = len(seen_labels)
    return report


def validate_brand_json_dataset(json_path: Path) -> DatasetValidationReport:
    """Validate top_10k_brands.json categories and deduplicate aliases."""
    report = DatasetValidationReport(dataset_name=json_path.name)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    categories = payload.get("categories", {})
    seen: Set[str] = set()

    for _cat, aliases in categories.items():
        if not isinstance(aliases, list):
            continue
        for alias in aliases:
            report.total_records += 1
            norm = str(alias).strip().lower()
            if not norm:
                report.missing_values += 1
                report.invalid_records += 1
                continue
            if norm in seen:
                report.duplicate_records += 1
            else:
                seen.add(norm)
            report.valid_records += 1

    report.unique_valid_identifiers = len(seen)
    return report


def validate_merchant_json_dataset(json_path: Path) -> DatasetValidationReport:
    """Validate official_merchant_vpas.json entries."""
    report = DatasetValidationReport(dataset_name=json_path.name)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    entries = (
        payload.get("verified_public_official_vpas", [])
        + payload.get("representative_brand_merchants", [])
    )
    seen_vpas: Set[str] = set()

    for entry in entries:
        report.total_records += 1
        raw_vpa = (entry.get("vpa") or "").strip().lower()
        brand = (entry.get("brand") or "").strip()
        if not raw_vpa or not brand:
            report.missing_values += 1
            report.invalid_records += 1
            continue
        if not _UPI_VPA_RE.match(raw_vpa):
            report.invalid_records += 1
            continue
        if raw_vpa in seen_vpas:
            report.duplicate_records += 1
        else:
            seen_vpas.add(raw_vpa)
        report.valid_records += 1

    report.unique_valid_identifiers = len(seen_vpas)
    return report
