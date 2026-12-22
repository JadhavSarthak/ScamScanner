# ML Pipeline & Artifacts

## Directory Structure (`backend/ml/`)

- `models/onnx/upi_fraud_model.onnx` — Exported 12-feature LightGBM ONNX model.
- `models/lightgbm/upi_fraud_model.lgb` — LightGBM booster used by async SHAP `TreeExplainer`.
- `models/model_metadata.json` — Exact feature order, tensor shape, and threshold metadata.
- `preprocessing/features.py` — Feature extraction and normalization helpers.
- `inference/` — Reference ONNX inference (`ml_inference.py`) and SHAP worker (`shap_worker.py`).
- `training/` — Synthetic dataset generator (`generate_synthetic_data.py`) and ONNX exporter (`train_and_export_onnx.py`).
- `evaluation/` — Pipeline verification (`verify_pipeline.py`).
- `datasets/reference/` — Curated brand and merchant reference JSONs (`top_10k_brands.json`, `official_merchant_vpas.json`).
- `datasets/synthetic/` — Excluded from Git due to size (`~21 MB`). Regenerate locally using:
  ```bash
  cd backend
  python ml/training/generate_synthetic_data.py
  ```

## 12-Feature Ordering

The ONNX model requires the exact 12-feature order defined in `model_metadata.json`:
1. `amount`
2. `is_new_vpa`
3. `vpa_brand_similarity_score`
4. `is_collect_or_mandate`
5. `intent_source_risk`
6. `txns_last_60s`
7. `unique_receivers_60s`
8. `passthrough_delta_sec`
9. `is_odd_hour`
10. `sim_changed_24h`
11. `is_new_device`
12. `is_verified_merchant`

Missing telemetry features are **never** fabricated; ONNX inference is explicitly skipped with `missing_features` reported.
