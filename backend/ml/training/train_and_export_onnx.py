"""Train LightGBM UPI fraud classifier, evaluate, export to ONNX, and benchmark latency.

Outputs:
  - backend/app/data/upi_fraud_model.onnx  (for <10ms onnxruntime serving)
  - backend/app/data/upi_fraud_model.lgb   (native booster for async shap.TreeExplainer)
  - backend/app/data/model_metadata.json   (feature contract, metrics, parity, latency)

Usage:
    python -m ml_training.train_and_export_onnx
"""

from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import onnxruntime as ort
import pandas as pd
from onnxmltools import convert_lightgbm
from onnxmltools.convert.common.data_types import FloatTensorType
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from app.core.features import (
    FEATURE_NAMES,
    HIGH_RISK_THRESHOLD,
    LOW_RISK_THRESHOLD,
)
from ml_training.generate_synthetic_data import DEFAULT_OUTPUT_PATH, generate_dataset

APP_DATA_DIR = Path(__file__).resolve().parent.parent / "app" / "data"
DEFAULT_ONNX_PATH = APP_DATA_DIR / "upi_fraud_model.onnx"
DEFAULT_LGB_PATH = APP_DATA_DIR / "upi_fraud_model.lgb"
DEFAULT_META_PATH = APP_DATA_DIR / "model_metadata.json"


def _extract_onnx_probs(onnx_outputs: list[Any]) -> np.ndarray:
    """Safely extract positive-class probabilities from ONNX Runtime outputs."""
    probs = onnx_outputs[1]
    if isinstance(probs, np.ndarray):
        return probs[:, 1].astype(np.float64)
    # Fallback in case zipmap was ever left enabled
    return np.asarray([float(row[1]) for row in probs], dtype=np.float64)


def _evaluate_thresholds(y_true: np.ndarray, probs: np.ndarray) -> dict[str, Any]:
    results: dict[str, Any] = {}
    for name, thr in (("low_tier_0.40", LOW_RISK_THRESHOLD), ("high_tier_0.75", HIGH_RISK_THRESHOLD)):
        preds = (probs >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, preds).ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        results[name] = {
            "threshold": thr,
            "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
            "fpr": round(fpr, 4),
            "tp": int(tp),
            "fp": int(fp),
            "tn": int(tn),
            "fn": int(fn),
        }
    return results


def _scenario_tier_breakdown(df_test: pd.DataFrame, probs: np.ndarray) -> dict[str, dict[str, float]]:
    """Report % of each scenario landing in LOW / MEDIUM / HIGH tiers."""
    breakdown: dict[str, dict[str, float]] = {}
    temp = pd.DataFrame({"scenario": df_test["scenario"].values, "prob": probs})
    for scenario, group in temp.groupby("scenario"):
        p = group["prob"].values
        breakdown[str(scenario)] = {
            "count": int(len(p)),
            "mean_score": round(float(np.mean(p)), 4),
            "pct_low": round(float(np.mean(p < LOW_RISK_THRESHOLD) * 100), 1),
            "pct_medium": round(float(np.mean((p >= LOW_RISK_THRESHOLD) & (p <= HIGH_RISK_THRESHOLD)) * 100), 1),
            "pct_high": round(float(np.mean(p > HIGH_RISK_THRESHOLD) * 100), 1),
        }
    return breakdown


def _benchmark_onnx_latency(
    session: ort.InferenceSession,
    input_name: str,
    X_sample: np.ndarray,
    n_warmup: int = 50,
    n_runs: int = 1000,
) -> dict[str, float]:
    """Measure single-sample inference latency (ms) — matching real-time API traffic."""
    for i in range(n_warmup):
        session.run(None, {input_name: X_sample[i % len(X_sample) : i % len(X_sample) + 1]})

    latencies_ms = np.empty(n_runs, dtype=np.float64)
    for i in range(n_runs):
        row = X_sample[i % len(X_sample) : i % len(X_sample) + 1]
        t0 = time.perf_counter()
        session.run(None, {input_name: row})
        latencies_ms[i] = (time.perf_counter() - t0) * 1000.0

    return {
        "runs": n_runs,
        "mean_ms": round(float(np.mean(latencies_ms)), 4),
        "p50_ms": round(float(np.percentile(latencies_ms, 50)), 4),
        "p95_ms": round(float(np.percentile(latencies_ms, 95)), 4),
        "p99_ms": round(float(np.percentile(latencies_ms, 99)), 4),
        "max_ms": round(float(np.max(latencies_ms)), 4),
    }


def train_and_export(
    data_path: Path,
    onnx_path: Path,
    lgb_path: Path,
    meta_path: Path,
    seed: int = 42,
) -> dict[str, Any]:
    if not data_path.exists():
        print(f"Dataset not found at {data_path}; generating 100,000 synthetic rows...")
        df = generate_dataset(n_samples=100_000, seed=seed)
        data_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(data_path, index=False)
    else:
        df = pd.read_csv(data_path)

    X = df[list(FEATURE_NAMES)].to_numpy(dtype=np.float32)
    y = df["label"].to_numpy(dtype=np.int32)

    # Stratified 70 / 15 / 15 split
    idx_all = np.arange(len(df))
    idx_train, idx_temp, y_train, y_temp = train_test_split(
        idx_all, y, test_size=0.30, stratify=y, random_state=seed
    )
    idx_val, idx_test, y_val, y_test = train_test_split(
        idx_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=seed
    )

    X_train, X_val, X_test = X[idx_train], X[idx_val], X[idx_test]
    df_test = df.iloc[idx_test].reset_index(drop=True)

    # Mild regularization keeps probabilities well-calibrated across tiers
    model = lgb.LGBMClassifier(
        objective="binary",
        n_estimators=400,
        learning_rate=0.04,
        num_leaves=31,
        max_depth=6,
        min_child_samples=40,
        subsample=0.85,
        subsample_freq=1,
        colsample_bytree=0.85,
        reg_alpha=0.5,
        reg_lambda=1.5,
        random_state=seed,
        n_jobs=-1,
        verbose=-1,
    )

    model.fit(
        X_train,
        y_train,
        eval_set=[(X_val, y_val)],
        eval_metric="binary_logloss",
        callbacks=[lgb.early_stopping(stopping_rounds=40, verbose=False)],
    )

    # Evaluate native LightGBM on untouched test set
    lgb_test_probs = model.predict_proba(X_test)[:, 1]
    roc_auc = float(roc_auc_score(y_test, lgb_test_probs))
    pr_auc = float(average_precision_score(y_test, lgb_test_probs))
    brier = float(brier_score_loss(y_test, lgb_test_probs))

    # Save native LightGBM booster for async SHAP TreeExplainer
    lgb_path.parent.mkdir(parents=True, exist_ok=True)
    model.booster_.save_model(str(lgb_path))

    # Convert LightGBM -> ONNX with zipmap=False so output is a pure float32 tensor
    initial_types = [("float_input", FloatTensorType([None, len(FEATURE_NAMES)]))]
    onnx_model = convert_lightgbm(
        model,
        initial_types=initial_types,
        target_opset=15,
        zipmap=False,
    )
    onnx_path.parent.mkdir(parents=True, exist_ok=True)
    onnx_path.write_bytes(onnx_model.SerializeToString())

    # Verify ONNX Runtime parity against native LightGBM
    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = 1
    sess_opts.inter_op_num_threads = 1
    sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

    session = ort.InferenceSession(str(onnx_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    onnx_outputs = session.run(None, {input_name: X_test})
    onnx_test_probs = _extract_onnx_probs(onnx_outputs)

    max_parity_diff = float(np.max(np.abs(lgb_test_probs - onnx_test_probs)))
    if max_parity_diff > 1e-3:
        raise RuntimeError(f"ONNX parity check failed! max |LGB - ONNX| = {max_parity_diff:.6f}")

    # Benchmark single-sample latency
    latency = _benchmark_onnx_latency(session, input_name, X_test, n_warmup=50, n_runs=1000)

    # Feature importance (gain)
    importances = model.booster_.feature_importance(importance_type="gain")
    total_gain = float(np.sum(importances)) or 1.0
    feature_importance = {
        name: round(float(val / total_gain), 4)
        for name, val in sorted(zip(FEATURE_NAMES, importances), key=lambda kv: kv[1], reverse=True)
    }

    metadata: dict[str, Any] = {
        "model_name": "upi_fraud_lightgbm_onnx",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "feature_names": list(FEATURE_NAMES),
        "n_features": len(FEATURE_NAMES),
        "best_iteration": int(model.best_iteration_ or model.n_estimators),
        "thresholds": {
            "low_risk_max": LOW_RISK_THRESHOLD,
            "high_risk_min": HIGH_RISK_THRESHOLD,
        },
        "dataset": {
            "path": str(data_path),
            "total_rows": int(len(df)),
            "train_rows": int(len(X_train)),
            "val_rows": int(len(X_val)),
            "test_rows": int(len(X_test)),
            "fraud_rate": round(float(y.mean()), 4),
        },
        "metrics_test": {
            "roc_auc": round(roc_auc, 4),
            "pr_auc": round(pr_auc, 4),
            "brier_score": round(brier, 4),
            "thresholds": _evaluate_thresholds(y_test, onnx_test_probs),
        },
        "scenario_tier_breakdown_test": _scenario_tier_breakdown(df_test, onnx_test_probs),
        "feature_importance_gain": feature_importance,
        "onnx_parity_max_abs_diff": round(max_parity_diff, 8),
        "onnx_latency_single_sample": latency,
    }

    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    # Pretty summary
    print("=== UPI Fraud LightGBM -> ONNX Training Complete ===")
    print(f"Best iteration   : {metadata['best_iteration']}")
    print(f"Test ROC-AUC     : {roc_auc:.4f}")
    print(f"Test PR-AUC      : {pr_auc:.4f}")
    print(f"Test Brier Score : {brier:.4f}")
    print(f"ONNX Parity Diff : {max_parity_diff:.2e} (PASS)")
    print(
        f"ONNX Latency     : mean={latency['mean_ms']}ms | "
        f"p50={latency['p50_ms']}ms | p95={latency['p95_ms']}ms | p99={latency['p99_ms']}ms"
    )
    print("\nThreshold Performance (Test Set):")
    for key, stats in metadata["metrics_test"]["thresholds"].items():
        print(
            f"  {key:<16} P={stats['precision']:.3f} R={stats['recall']:.3f} "
            f"F1={stats['f1']:.3f} FPR={stats['fpr']:.3f}"
        )
    print("\nScenario Tier Breakdown (Test Set %):")
    print(f"  {'Scenario':<24} {'Mean':>6} {'LOW':>7} {'MED':>7} {'HIGH':>7}")
    for sc, info in sorted(metadata["scenario_tier_breakdown_test"].items()):
        print(
            f"  {sc:<24} {info['mean_score']:>6.3f} "
            f"{info['pct_low']:>6.1f}% {info['pct_medium']:>6.1f}% {info['pct_high']:>6.1f}%"
        )
    print(f"\nSaved ONNX model : {onnx_path} ({onnx_path.stat().st_size / 1024:.1f} KB)")
    print(f"Saved LGB model  : {lgb_path} ({lgb_path.stat().st_size / 1024:.1f} KB)")
    print(f"Saved metadata   : {meta_path}")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train LightGBM & export ONNX UPI fraud model.")
    parser.add_argument("--data", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument("--onnx-out", type=Path, default=DEFAULT_ONNX_PATH)
    parser.add_argument("--lgb-out", type=Path, default=DEFAULT_LGB_PATH)
    parser.add_argument("--meta-out", type=Path, default=DEFAULT_META_PATH)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    train_and_export(
        data_path=args.data,
        onnx_path=args.onnx_out,
        lgb_path=args.lgb_out,
        meta_path=args.meta_out,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
