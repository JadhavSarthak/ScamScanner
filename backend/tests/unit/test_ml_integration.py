"""Tests for ML Integration: Dataset Validation, CSV Import, and ONNX Model Loading."""

import json
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import onnxruntime as ort
from sqlalchemy.orm import Session

from app.database.models import BrandRegistry, MerchantRegistry, VpaIntelligenceRecord
from app.services.ml.ml_dataset_validator import (
    validate_brand_json_dataset,
    validate_merchant_json_dataset,
    validate_vpa_csv_dataset,
)
from app.services.ml.ml_service import OnnxMLService
from scripts.import_ml_datasets import (
    import_brands_json,
    import_merchants_json,
    import_vpa_csv_in_batches,
)


def test_dataset_validators_on_sample_files(tmp_path: Path) -> None:
    csv_file = tmp_path / "sample.csv"
    csv_file.write_text(
        "receiver_vpa,label,amount,scenario\n"
        "shop@ybl,0,100,normal\n"
        "shop@ybl,0,200,normal\n"
        "conflict@okaxis,0,150,normal\n"
        "conflict@okaxis,1,900,scam\n"
        "invalid_vpa,1,500,scam\n"
        ",1,500,missing\n",
        encoding="utf-8",
    )
    rep = validate_vpa_csv_dataset(csv_file)
    assert rep.total_records == 6
    assert rep.valid_records == 4
    assert rep.invalid_records == 2
    assert rep.missing_values == 1
    assert rep.duplicate_records == 2
    assert rep.conflicting_records == 1
    assert rep.unique_valid_identifiers == 2


def test_brand_and_merchant_json_validators() -> None:
    datasets_dir = Path(__file__).resolve().parents[2] / "ml" / "datasets" / "reference"
    b_rep = validate_brand_json_dataset(datasets_dir / "top_10k_brands.json")
    assert b_rep.total_records > 400
    assert b_rep.invalid_records == 0

    m_rep = validate_merchant_json_dataset(datasets_dir / "official_merchant_vpas.json")
    assert m_rep.total_records > 50
    assert m_rep.invalid_records == 0


def test_csv_import_dry_run_batch_and_idempotent_retry(
    db_session: Session, tmp_path: Path
) -> None:
    csv_file = tmp_path / "tx.csv"
    csv_file.write_text(
        "receiver_vpa,label,amount,scenario\n"
        "alice@ybl,0,100,normal\n"
        "bob@okaxis,1,500,scam\n"
        "alice@ybl,0,150,normal\n"
        "badvpa,1,300,scam\n",
        encoding="utf-8",
    )

    # Dry run writes nothing
    dry = import_vpa_csv_in_batches(db_session, csv_file, batch_size=2, dry_run=True)
    assert dry["dry_run"] is True
    assert dry["imported_unique_vpas"] == 2
    assert db_session.query(VpaIntelligenceRecord).count() == 0

    # Real import + idempotent retry
    res1 = import_vpa_csv_in_batches(db_session, csv_file, batch_size=1, dry_run=False)
    assert res1["imported_unique_vpas"] == 2
    assert res1["rejected"] == 1
    assert db_session.query(VpaIntelligenceRecord).count() == 2

    res2 = import_vpa_csv_in_batches(db_session, csv_file, batch_size=1, dry_run=False)
    assert res2["imported_unique_vpas"] == 2
    assert db_session.query(VpaIntelligenceRecord).count() == 2

    # Ensure synthetic VPAs are NEVER marked source_verified=True
    for row in db_session.query(VpaIntelligenceRecord).all():
        assert row.source_verified is False


def test_brand_and_merchant_import(db_session: Session) -> None:
    datasets_dir = Path(__file__).resolve().parents[2] / "ml" / "datasets" / "reference"
    b = import_brands_json(db_session, datasets_dir / "top_10k_brands.json")
    assert b["imported"] > 400
    assert db_session.query(BrandRegistry).count() == b["imported"]

    m = import_merchants_json(db_session, datasets_dir / "official_merchant_vpas.json")
    assert m["imported"] > 50
    assert db_session.query(MerchantRegistry).count() == m["imported"]


def test_onnx_model_loading_and_prediction() -> None:
    ml_dir = Path(__file__).resolve().parents[2] / "ml" / "models"
    onnx_path = ml_dir / "onnx" / "upi_fraud_model.onnx"
    meta_path = ml_dir / "model_metadata.json"

    assert onnx_path.exists()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["n_features"] == 12

    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    inp = sess.get_inputs()[0]
    assert inp.name == "float_input"
    assert inp.shape == [None, 12]

    sample = np.array(
        [[1500.0, 1.0, 0.92, 1.0, 0.88, 4.0, 3.0, 15.0, 1.0, 1.0, 1.0, 0.0]],
        dtype=np.float32,
    )
    outputs = sess.run(None, {inp.name: sample})
    label = int(outputs[0][0])
    probs = np.asarray(outputs[1])
    assert label in (0, 1)
    assert probs.shape == (1, 2)
    assert abs(float(probs.sum()) - 1.0) < 1e-4


def test_missing_model_and_supabase_unavailable() -> None:
    svc = OnnxMLService(model_path="ml/models/does_not_exist.onnx")
    assert svc.model_available is False
    prob, pred, lat, avail = svc.predict({"amount": 100.0})
    assert prob is None and pred is None and lat is None and avail is False

    broken_db = MagicMock()
    broken_db.commit.side_effect = RuntimeError("Supabase unavailable")
    try:
        import_vpa_csv_in_batches(
            broken_db,
            Path(__file__).resolve().parents[1] / "ml" / "datasets" / "synthetic_upi_transactions.csv",
            max_rows=5,
        )
    except RuntimeError:
        pass
