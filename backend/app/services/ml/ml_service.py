"""ONNX Runtime ML integration service for the 12-feature LightGBM fraud model."""

import json
import math
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import onnxruntime as ort

from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.brand_detector import BrandDetectionResult
from app.schemas.fraud_firewall import MlInferenceSummary
from app.schemas.transaction_velocity import MuleRiskResult
from app.schemas.upi_parser import UpiIntentType, UpiParseResponse
from app.schemas.vpa_reputation import VpaReputationLookupResponse

logger = get_logger(__name__)

# Exact 12-feature order from ml/models/model_metadata.json
DEFAULT_FEATURE_ORDER: List[str] = [
    "amount",
    "is_new_vpa",
    "vpa_brand_similarity_score",
    "is_collect_or_mandate",
    "intent_source_risk",
    "txns_last_60s",
    "unique_receivers_60s",
    "passthrough_delta_sec",
    "is_odd_hour",
    "sim_changed_24h",
    "is_new_device",
    "is_verified_merchant",
]

_INTENT_SOURCE_RISK_MAP: Dict[str, float] = {
    "in_app_camera": 0.05,
    "camera_qr": 0.05,
    "verified_merchant_app": 0.05,
    "direct_paste": 0.25,
    "chrome_extension": 0.35,
    "chrome_dom": 0.35,
    "browser": 0.45,
    "email": 0.65,
    "sms": 0.75,
    "whatsapp": 0.88,
    "telegram": 0.90,
}


def compute_intent_source_risk(intent_source: str) -> float:
    """Map originating app/context string to a normalized [0.0, 1.0] risk weight."""
    src = intent_source.lower()
    for key, weight in _INTENT_SOURCE_RISK_MAP.items():
        if key in src:
            return weight
    return 0.40


def _is_ist_odd_hour(override: Optional[bool]) -> float:
    if override is not None:
        return 1.0 if override else 0.0
    ist_now = datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)
    return 1.0 if 0 <= ist_now.hour < 5 else 0.0


def build_12_features_from_pipeline(
    *,
    amount: Optional[float],
    parsed_upi: UpiParseResponse,
    brand_analysis: Optional[BrandDetectionResult],
    reputation: Optional[VpaReputationLookupResponse],
    transaction_intel: Optional[MuleRiskResult],
    intent_source: str,
    is_new_vpa: Optional[bool],
    sim_changed_24h: Optional[bool],
    is_new_device: Optional[bool],
    is_odd_hour: Optional[bool],
) -> Tuple[Optional[Dict[str, float]], List[str]]:
    """Assemble the exact 12-feature dictionary without fabricating missing telemetry.

    Returns (features_dict_or_None, missing_feature_names).
    """
    missing: List[str] = []
    effective_amount = amount if amount is not None else parsed_upi.fields.am
    if effective_amount is None:
        missing.append("amount")
    if is_new_vpa is None:
        missing.append("is_new_vpa")
    if sim_changed_24h is None:
        missing.append("sim_changed_24h")
    if is_new_device is None:
        missing.append("is_new_device")

    if missing:
        return None, missing

    brand_sim_0_1 = (
        round(max(0.0, min(1.0, float(brand_analysis.similarity_score) / 100.0)), 4)
        if brand_analysis is not None
        else 0.0
    )
    is_collect_or_mandate = (
        1.0
        if parsed_upi.intent_type in (UpiIntentType.COLLECT, UpiIntentType.MANDATE)
        else 0.0
    )

    if transaction_intel is not None:
        vf = transaction_intel.velocity_features
        txns_60s = float(vf.txns_last_60s)
        uniq_recv_60s = float(vf.unique_receivers_60s)
        passthrough_delta = (
            float(vf.inbound_to_outbound_delta_sec)
            if vf.inbound_to_outbound_delta_sec is not None
            else 3600.0
        )
    else:
        txns_60s = 0.0
        uniq_recv_60s = 0.0
        passthrough_delta = 3600.0

    is_verified_merchant = (
        1.0 if (reputation is not None and reputation.source_verified) else 0.0
    )

    return (
        {
            "amount": float(effective_amount),  # type: ignore[arg-type]
            "is_new_vpa": 1.0 if is_new_vpa else 0.0,
            "vpa_brand_similarity_score": brand_sim_0_1,
            "is_collect_or_mandate": is_collect_or_mandate,
            "intent_source_risk": compute_intent_source_risk(intent_source),
            "txns_last_60s": txns_60s,
            "unique_receivers_60s": uniq_recv_60s,
            "passthrough_delta_sec": min(3600.0, max(0.0, passthrough_delta)),
            "is_odd_hour": _is_ist_odd_hour(is_odd_hour),
            "sim_changed_24h": 1.0 if sim_changed_24h else 0.0,
            "is_new_device": 1.0 if is_new_device else 0.0,
            "is_verified_merchant": is_verified_merchant,
        },
        [],
    )


def build_feature_vector(
    request: Any,
    amount: float,
    firewall: Any,
    velocity: Any,
) -> Dict[str, float]:
    """Legacy helper retained for unit test compatibility."""
    return {
        "amount": float(amount),
        "is_new_vpa": 1.0 if getattr(request, "is_new_vpa", True) else 0.0,
        "vpa_brand_similarity_score": round(float(getattr(firewall, "brand_similarity", 0.0)) / 100.0, 4),
        "is_collect_or_mandate": 1.0 if getattr(firewall, "intent_type", "pay") in ("collect", "mandate") else 0.0,
        "intent_source_risk": compute_intent_source_risk(getattr(request, "intent_source", "unknown")),
        "txns_last_60s": float(getattr(velocity, "txns_last_60s", 0)),
        "unique_receivers_60s": float(getattr(velocity, "unique_receivers_60s", 0)),
        "passthrough_delta_sec": float(getattr(velocity, "passthrough_delta_sec", None) or 3600.0),
        "is_odd_hour": _is_ist_odd_hour(getattr(request, "is_odd_hour", None)),
        "sim_changed_24h": 1.0 if getattr(request, "sim_changed_24h", False) else 0.0,
        "is_new_device": 1.0 if getattr(request, "is_new_device", False) else 0.0,
        "is_verified_merchant": 0.0,
    }


def _resolve_path(raw_path: str) -> Path:
    path = Path(raw_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parents[3] / raw_path
    return path


class OnnxMLService:
    """Loads the 12-feature LightGBM ONNX model once at startup and scores safely."""

    def __init__(
        self,
        model_path: Optional[str] = None,
        metadata_path: Optional[str] = None,
    ):
        settings = get_settings()
        self.model_path = _resolve_path(model_path or settings.ONNX_MODEL_PATH)
        self.metadata_path = _resolve_path(metadata_path or settings.ONNX_METADATA_PATH)
        self.decision_threshold = settings.ML_DECISION_THRESHOLD
        self.model_version = settings.ML_MODEL_VERSION

        self.session: Optional[ort.InferenceSession] = None
        self.input_name: Optional[str] = None
        self.input_shape: Optional[List[Any]] = None
        self.input_dtype: np.dtype = np.dtype(np.float32)
        self.model_available: bool = False
        self.metadata: Dict[str, Any] = {}
        self.feature_order: List[str] = list(DEFAULT_FEATURE_ORDER)
        self.preprocessing: Dict[str, Any] = {}
        self.output_semantics: str = "probabilities"
        self.positive_class_index: int = 1

        self._load_metadata_file()
        self._load_model()

    def _load_metadata_file(self) -> None:
        if not self.metadata_path.exists():
            return
        try:
            with self.metadata_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                self._apply_metadata_dict(data)
        except Exception as exc:
            logger.warning("Failed to read ONNX metadata file %s: %s", self.metadata_path, exc)

    def _apply_metadata_dict(self, data: Dict[str, Any]) -> None:
        self.metadata.update(data)
        # Support both `feature_names` (ML repo) and `feature_order`
        raw_features = data.get("feature_names") or data.get("feature_order")
        if isinstance(raw_features, list) and raw_features:
            self.feature_order = [str(f) for f in raw_features]
        if isinstance(data.get("model_name"), str):
            self.model_version = data["model_name"]
        elif isinstance(data.get("model_version"), str):
            self.model_version = data["model_version"]
        if isinstance(data.get("preprocessing"), dict):
            self.preprocessing = data["preprocessing"]
        if isinstance(data.get("output_semantics"), str):
            self.output_semantics = data["output_semantics"]
        if "positive_class_index" in data:
            self.positive_class_index = int(data["positive_class_index"])
        if "decision_threshold" in data:
            self.decision_threshold = float(data["decision_threshold"])
        if data.get("input_dtype") == "float64":
            self.input_dtype = np.dtype(np.float64)

    def _load_model(self) -> None:
        if not self.model_path.exists():
            logger.warning(
                "ONNX model not found at %s; running in deterministic fallback mode.",
                self.model_path,
            )
            return

        try:
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            session = ort.InferenceSession(
                str(self.model_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )

            model_input = session.get_inputs()[0]
            self.input_name = self.metadata.get("input_name") or model_input.name
            self.input_shape = list(model_input.shape)
            if "double" in model_input.type:
                self.input_dtype = np.dtype(np.float64)

            self.metadata["onnx_input_name"] = self.input_name
            self.metadata["onnx_input_shape"] = self.input_shape
            self.metadata["onnx_outputs"] = [o.name for o in session.get_outputs()]

            # Warm up once so first live request hits steady-state latency
            dummy = np.zeros((1, len(self.feature_order)), dtype=self.input_dtype)
            session.run(None, {self.input_name: dummy})

            self.session = session
            self.model_available = True
            logger.info("Loaded and warmed up ONNX fraud model from %s", self.model_path)
        except Exception as exc:
            logger.warning("Failed to load ONNX model (%s): %s", self.model_path, exc)
            self.session = None
            self.model_available = False

    def get_metadata(self) -> Dict[str, Any]:
        return {
            "model_available": self.model_available,
            "model_version": self.model_version,
            "feature_order": self.feature_order,
            "n_features": len(self.feature_order),
            "onnx_input_shape": self.input_shape,
            "decision_threshold": self.decision_threshold,
        }

    def _preprocess_features(self, raw_features: Dict[str, float]) -> np.ndarray:
        ordered_values: List[float] = []
        for name in self.feature_order:
            if name not in raw_features:
                raise ValueError(f"Missing required model feature: {name}")
            val = float(raw_features[name])
            if math.isnan(val) or math.isinf(val):
                raise ValueError(f"Invalid non-finite value for feature '{name}': {val}")
            ordered_values.append(val)

        tensor = np.array([ordered_values], dtype=self.input_dtype)
        if self.input_shape and len(self.input_shape) == 2:
            expected_cols = self.input_shape[1]
            if isinstance(expected_cols, int) and tensor.shape[1] != expected_cols:
                raise ValueError(
                    f"Feature count {tensor.shape[1]} != ONNX input shape {self.input_shape}"
                )
        return tensor

    def _extract_probability(self, outputs: List[Any]) -> float:
        if not outputs:
            raise ValueError("ONNX model returned empty outputs.")
        probs_obj = outputs[1] if len(outputs) >= 2 else outputs[0]
        if isinstance(probs_obj, list) and probs_obj and isinstance(probs_obj[0], dict):
            prob_dict = probs_obj[0]
            return float(
                prob_dict.get(
                    self.positive_class_index,
                    prob_dict.get(str(self.positive_class_index), 0.0),
                )
            )
        arr = np.asarray(probs_obj)
        if arr.ndim == 2 and arr.shape[1] > self.positive_class_index:
            return float(arr[0, self.positive_class_index])
        return float(arr.ravel()[0])

    def predict(
        self, features: Dict[str, float]
    ) -> Tuple[Optional[float], Optional[int], Optional[float], bool]:
        """Run synchronous ONNX inference."""
        if not self.model_available or self.session is None or self.input_name is None:
            return None, None, None, False

        start_ns = time.perf_counter_ns()
        try:
            tensor = self._preprocess_features(features)
            outputs = self.session.run(None, {self.input_name: tensor})
            prob = max(0.0, min(1.0, self._extract_probability(outputs)))
            prediction = 1 if prob >= self.decision_threshold else 0
            latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 4)
            return prob, prediction, latency_ms, True
        except Exception as exc:
            logger.warning("ONNX inference failed gracefully: %s", exc)
            return None, None, None, self.model_available

    def score_pipeline_features(
        self,
        features: Optional[Dict[str, float]],
        missing_features: List[str],
    ) -> MlInferenceSummary:
        """Score pipeline features or return explicit skip/unavailable status."""
        if missing_features or features is None:
            return MlInferenceSummary(
                status="SKIPPED_MISSING_FEATURES",
                model_available=self.model_available,
                model_version=self.model_version,
                missing_features=missing_features,
            )
        if not self.model_available:
            return MlInferenceSummary(
                status="MODEL_UNAVAILABLE",
                model_available=False,
                model_version=self.model_version,
            )
        prob, pred, lat_ms, avail = self.predict(features)
        if prob is None:
            return MlInferenceSummary(
                status="INFERENCE_ERROR_FALLBACK",
                model_available=avail,
                model_version=self.model_version,
            )
        return MlInferenceSummary(
            status="SCORED",
            model_available=True,
            model_version=self.model_version,
            fraud_probability=round(prob, 4),
            predicted_class=pred,
            inference_ms=lat_ms,
            missing_features=[],
        )


_ml_service: Optional[OnnxMLService] = None


def get_ml_service() -> OnnxMLService:
    """Return singleton OnnxMLService instance."""
    global _ml_service
    if _ml_service is None:
        _ml_service = OnnxMLService()
    return _ml_service
