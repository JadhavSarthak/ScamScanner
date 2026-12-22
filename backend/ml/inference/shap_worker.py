"""Asynchronous SHAP TreeExplainer worker for audit logging & Threat Showcase.

Runs AFTER the synchronous ONNX verdict is returned to the client (e.g., via FastAPI
`BackgroundTasks`), ensuring explainability adds ZERO latency to the user's payment flow.
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

import lightgbm as lgb
import numpy as np
import shap

from app.core.features import FEATURE_LABELS, FEATURE_NAMES, build_feature_vector, format_shap_label

logger = logging.getLogger(__name__)

DEFAULT_LGB_PATH = Path(__file__).resolve().parent.parent / "models" / "lightgbm" / "upi_fraud_model.lgb"


@dataclass(frozen=True)
class ShapContribution:
    feature: str
    label: str
    value: float
    shap_value: float
    direction: str  # "increases_risk" | "reduces_risk"


@dataclass(frozen=True)
class ShapAuditRecord:
    tx_id: str
    timestamp_utc: str
    risk_score: float
    tier: str
    vpa: str | None
    inference_ms: float
    base_value: float
    top_contributors: list[dict[str, Any]]
    summary: str


class AsyncShapExplainer:
    """Computes local SHAP attributions from the native LightGBM booster."""

    def __init__(
        self,
        lgb_model_path: Path | str | None = None,
        history_size: int = 100,
    ) -> None:
        self.model_path = Path(lgb_model_path) if lgb_model_path else DEFAULT_LGB_PATH
        if not self.model_path.exists():
            raise FileNotFoundError(
                f"Native LightGBM model not found at {self.model_path}. "
                "Run `python -m ml_training.train_and_export_onnx` first."
            )

        self.booster = lgb.Booster(model_file=str(self.model_path))
        self.explainer = shap.TreeExplainer(self.booster)
        self._recent_logs: deque[dict[str, Any]] = deque(maxlen=history_size)

    def _extract_positive_shap(self, vector: np.ndarray) -> tuple[np.ndarray, float]:
        """Normalize SHAP output shapes across SHAP/LightGBM versions."""
        raw_values = self.explainer.shap_values(vector)
        expected = self.explainer.expected_value

        if isinstance(raw_values, list):
            # Binary classifiers on older SHAP return [neg_class, pos_class]
            vals = np.asarray(raw_values[1], dtype=np.float64)[0]
            base = float(np.asarray(expected).ravel()[1])
        else:
            arr = np.asarray(raw_values, dtype=np.float64)
            if arr.ndim == 3:
                vals = arr[0, :, 1]
                base = float(np.asarray(expected).ravel()[1])
            else:
                vals = arr[0]
                base = float(np.asarray(expected).ravel()[0])
        return vals, base

    def explain(
        self,
        raw_features: Mapping[str, Any],
        *,
        top_k: int = 3,
    ) -> tuple[list[ShapContribution], float]:
        """Return top-k SHAP contributors sorted by absolute impact (log-odds scale)."""
        vector = build_feature_vector(raw_features)
        shap_vals, base_value = self._extract_positive_shap(vector)
        row_vals = vector[0]

        items: list[ShapContribution] = []
        for idx, name in enumerate(FEATURE_NAMES):
            sv = float(shap_vals[idx])
            val = float(row_vals[idx])
            items.append(
                ShapContribution(
                    feature=name,
                    label=format_shap_label(name, val, sv),
                    value=round(val, 4),
                    shap_value=round(sv, 4),
                    direction="increases_risk" if sv >= 0 else "reduces_risk",
                )
            )

        # Prefer showing positive risk drivers first when risk is elevated; sort by |SHAP|
        items.sort(key=lambda c: abs(c.shap_value), reverse=True)
        return items[:top_k], round(base_value, 4)

    def process_background_task(
        self,
        *,
        tx_id: str,
        raw_features: Mapping[str, Any],
        risk_score: float,
        tier: str,
        inference_ms: float,
        vpa: str | None = None,
        sink: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Entry point designed for FastAPI `background_tasks.add_task(...)`."""
        top_items, base_value = self.explain(raw_features, top_k=3)
        parts = [
            f"{c.shap_value:+.2f} {c.label}"
            for c in top_items
        ]
        summary = " | ".join(parts)

        record = ShapAuditRecord(
            tx_id=tx_id,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            risk_score=round(float(risk_score), 4),
            tier=tier,
            vpa=vpa,
            inference_ms=round(float(inference_ms), 4),
            base_value=base_value,
            top_contributors=[asdict(c) for c in top_items],
            summary=summary,
        )
        payload = asdict(record)
        self._recent_logs.appendleft(payload)

        if sink is not None:
            try:
                sink(payload)
            except Exception as exc:  # pragma: no cover - never crash background task
                logger.warning("SHAP sink failed for tx_id=%s: %s", tx_id, exc)

        logger.info("SHAP audit [%s] tier=%s score=%.3f :: %s", tx_id, tier, risk_score, summary)
        return payload

    def recent_explanations(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return newest audit explanations for `/intel` Threat Showcase."""
        return list(self._recent_logs)[:limit]


_EXPLAINER_INSTANCE: AsyncShapExplainer | None = None


def get_shap_explainer() -> AsyncShapExplainer:
    global _EXPLAINER_INSTANCE
    if _EXPLAINER_INSTANCE is None:
        _EXPLAINER_INSTANCE = AsyncShapExplainer()
    return _EXPLAINER_INSTANCE
