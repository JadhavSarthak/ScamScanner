# UPI Fraud Shield — ML Component

This directory contains the ML engineering deliverables for the **Real-Time UPI Fraud Detection, Intervention & Crowdsourced Threat Intelligence Ecosystem**.

## Structure

- [app/core/features.py](app/core/features.py) — Single source of truth for `FEATURE_NAMES`, homoglyph-aware `BrandSimilarityScorer`, intent referrer risk map, feature validation, and risk tier thresholds.
- [app/core/ml_inference.py](app/core/ml_inference.py) — Thread-safe ONNX Runtime wrapper (`UPIFraudScorer`) for single-transaction scoring (`target < 5 ms`).
- [app/core/shap_worker.py](app/core/shap_worker.py) — Post-response `shap.TreeExplainer` worker (`AsyncShapExplainer`) designed for FastAPI `BackgroundTasks` and the `/intel` Threat Showcase.
- [app/data/top_10k_brands.json](app/data/top_10k_brands.json) — Curated seed list of Indian banks, UPI apps, utilities, government/law-enforcement targets, e-commerce, couriers, telecom, travel, food, insurance, and scam keywords.
- [ml_training/generate_synthetic_data.py](ml_training/generate_synthetic_data.py) — Generates 100,000 realistic synthetic UPI transactions covering 7 legitimate and 6 fraud scenarios with overlapping tails and label noise.
- [ml_training/train_and_export_onnx.py](ml_training/train_and_export_onnx.py) — Stratified 70/15/15 split, LightGBM training, test evaluation (`ROC-AUC`, `PR-AUC`, `Brier`, per-scenario tier breakdown), native `.lgb` + ONNX (`.onnx`, `zipmap=False`) export, parity check, and 1,000-run single-sample latency benchmark.
- [ml_training/verify_pipeline.py](ml_training/verify_pipeline.py) — End-to-end smoke test covering brand homoglyphs, ONNX inference, and async SHAP across the demo walkthrough scenarios.

## Feature Contract (12 Ordered Float32 Features)

| # | Feature | Type / Range | Source |
|---|---------|-------------|--------|
| 0 | `amount` | float INR (`0–500000`) | Payload |
| 1 | `is_new_vpa` | `0 / 1` | History / Client |
| 2 | `vpa_brand_similarity_score` | float `0–1` | `BrandSimilarityScorer` |
| 3 | `is_collect_or_mandate` | `0 / 1` | `firewall.py` |
| 4 | `intent_source_risk` | float `0–1` | `resolve_intent_source_risk()` |
| 5 | `txns_last_60s` | int `>= 0` | `redis_velocity.py` |
| 6 | `unique_receivers_60s` | int `>= 0` | `redis_velocity.py` |
| 7 | `passthrough_delta_sec` | float `0–3600` (`3600` = none) | `redis_velocity.py` |
| 8 | `is_odd_hour` | `0 / 1` (00:00–05:00) | Timestamp / Demo flag |
| 9 | `sim_changed_24h` | `0 / 1` | Device / Demo flag |
| 10 | `is_new_device` | `0 / 1` | Device / Demo flag |
| 11 | `is_verified_merchant` | `0 / 1` (valid MCC + sig) | `firewall.py` |

## Risk Tiers

| Tier | Score | Action | Cooldown |
|------|-------|--------|----------|
| `LOW` | `< 0.40` | `ALLOW_HANDOFF` | `0s` |
| `MEDIUM` | `0.40 – 0.75` | `COOLING_PAUSE_30S` | `30s` |
| `HIGH` | `> 0.75` (or firewall override) | `ESCROW_HOLD_4H` | `14400s` (4h) |

## Quickstart (from `backend/`)

> Recommended runtime: **Python 3.11 or 3.12** (best wheel support for `onnxruntime`, `lightgbm`, `onnxmltools`, and `shap`).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m ml_training.generate_synthetic_data --n-samples 100000 --seed 42
python -m ml_training.train_and_export_onnx
python -m ml_training.verify_pipeline
```
