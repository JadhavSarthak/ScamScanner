"""Sub-10ms ONNX Runtime inference engine for real-time UPI fraud scoring.

Loads `upi_fraud_model.onnx` once at startup and exposes a clean `score()` method
for FastAPI endpoints (`/api/v1/analyze`).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

import numpy as np
import onnxruntime as ort

from app.core.features import (
    FEATURE_NAMES,
    RiskTierDecision,
    build_feature_dict,
    build_feature_vector,
    classify_risk_tier,
)

DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
DEFAULT_ONNX_PATH = DEFAULT_MODEL_DIR / "onnx" / "upi_fraud_model.onnx"
DEFAULT_META_PATH = DEFAULT_MODEL_DIR / "model_metadata.json"


@dataclass(frozen=True)
class InferenceResult:
    risk_score: float
    tier: str
    action: str
    cooldown_seconds: int
    message: str
    inference_ms: float
    features: dict[str, float]

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "tier": self.tier,
            "action": self.action,
            "cooldown_seconds": self.cooldown_seconds,
            "message": self.message,
            "inference_ms": self.inference_ms,
            "features": self.features,
        }


class UPIFraudScorer:
    """Thread-safe ONNX Runtime wrapper for single-transaction scoring."""

    def __init__(
        self,
        model_path: Path | str | None = None,
        metadata_path: Path | str | None = None,
    ) -> None:
        self.model_path = Path(model_path) if model_path else DEFAULT_ONNX_PATH
        self.metadata_path = Path(metadata_path) if metadata_path else DEFAULT_META_PATH

        if not self.model_path.exists():
            raise FileNotFoundError(
                f"ONNX model not found at {self.model_path}. "
                "Run `python -m ml_training.train_and_export_onnx` first."
            )

        self.metadata: dict[str, Any] = {}
        if self.metadata_path.exists():
            self.metadata = json.loads(self.metadata_path.read_text(encoding="utf-8"))
            trained_features = tuple(self.metadata.get("feature_names", ()))
            if trained_features and trained_features != FEATURE_NAMES:
                raise ValueError(
                    f"Feature schema mismatch! Model expects {trained_features}, "
                    f"but code defines {FEATURE_NAMES}."
                )

        # Single-threaded intra-op execution minimizes thread-pool jitter on tiny trees
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        self.session = ort.InferenceSession(
            str(self.model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_name = self.session.get_inputs()[0].name

        # Warm up session once so the very first user request hits steady-state latency
        dummy = np.zeros((1, len(FEATURE_NAMES)), dtype=np.float32)
        self.session.run(None, {self.input_name: dummy})

    def score(
        self,
        raw_features: Mapping[str, Any],
        *,
        firewall_force_high: bool = False,
    ) -> InferenceResult:
        """Score a single transaction feature dict and return verdict + latency."""
        feature_dict = build_feature_dict(raw_features)
        vector = build_feature_vector(feature_dict)

        t0 = time.perf_counter()
        outputs = self.session.run(None, {self.input_name: vector})
        inference_ms = (time.perf_counter() - t0) * 1000.0

        probs = outputs[1]
        if isinstance(probs, np.ndarray):
            risk_score = float(probs[0, 1])
        else:
            risk_score = float(probs[0][1])

        risk_score = float(np.clip(risk_score, 0.0, 1.0))
        decision: RiskTierDecision = classify_risk_tier(
            risk_score, force_high=firewall_force_high
        )

        return InferenceResult(
            risk_score=round(risk_score, 4),
            tier=decision.tier,
            action=decision.action,
            cooldown_seconds=decision.cooldown_seconds,
            message=decision.message,
            inference_ms=round(inference_ms, 4),
            features=feature_dict,
        )


# Lazy singleton for FastAPI dependency injection
_SCORER_INSTANCE: UPIFraudScorer | None = None


def get_scorer() -> UPIFraudScorer:
    global _SCORER_INSTANCE
    if _SCORER_INSTANCE is None:
        _SCORER_INSTANCE = UPIFraudScorer()
    return _SCORER_INSTANCE
