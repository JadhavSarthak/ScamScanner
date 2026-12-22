"""Asynchronous SHAP background worker using the trained model & preprocessing."""

import queue
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import lightgbm as lgb
import numpy as np
import shap
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger
from app.database.connection import SessionLocal
from app.database.models import ShapExplanation
from app.services.ml.ml_service import OnnxMLService, get_ml_service
from app.services.infrastructure.redis_service import get_redis_service

logger = get_logger(__name__)

_FEATURE_LABELS: Dict[str, str] = {
    "amount": "Transfer Amount (INR)",
    "is_new_vpa": "First-Time Payee VPA",
    "vpa_brand_similarity_score": "Brand Homoglyph / Lookalike Match",
    "is_collect_or_mandate": "Collect / AutoPay Mandate Request",
    "intent_source_risk": "Untrusted Messaging / Browser Context",
    "txns_last_60s": "60s Transaction Burst",
    "unique_receivers_60s": "60s Mule Fan-Out Velocity",
    "passthrough_delta_sec": "Funds Pass-Through Speed",
    "is_odd_hour": "Odd-Hour Transaction (00:00-05:00 IST)",
    "sim_changed_24h": "SIM Swap < 24h",
    "is_new_device": "Unrecognized Device",
    "is_verified_merchant": "Authoritative Merchant Verification",
}


@dataclass
class ShapJob:
    """Queued explanation job for a scored transaction."""

    tx_id: str
    features: Dict[str, float]
    prediction_score: float
    db_bind: Optional[Engine] = None


class ShapBackgroundWorker:
    """Dedicated background worker queue for async SHAP explanation generation."""

    def __init__(self, ml_service: Optional[OnnxMLService] = None):
        settings = get_settings()
        self._ml_service = ml_service or get_ml_service()
        self._queue: queue.Queue[Optional[ShapJob]] = queue.Queue(maxsize=1000)
        self._thread: Optional[threading.Thread] = None
        self._running = False

        self._tree_explainer: Optional[shap.TreeExplainer] = None
        self._kernel_explainer: Optional[shap.KernelExplainer] = None
        self._explainer_mode: str = "unavailable"

        lgbm_path = Path(settings.LGBM_MODEL_PATH)
        if not lgbm_path.is_absolute():
            lgbm_path = Path(__file__).resolve().parents[3] / settings.LGBM_MODEL_PATH
        self._lgbm_path = lgbm_path
        self._init_explainer()

    def _init_explainer(self) -> None:
        # 1. Prefer native LightGBM model + TreeExplainer when supplied
        if self._lgbm_path.exists():
            try:
                model_text = self._lgbm_path.read_text(encoding="utf-8").replace("\r\n", "\n")
                booster = lgb.Booster(model_str=model_text)
                self._tree_explainer = shap.TreeExplainer(booster)
                self._explainer_mode = "lightgbm_tree_explainer"
                logger.info("Initialized SHAP TreeExplainer from %s", self._lgbm_path)
                return
            except Exception as exc:
                logger.warning("Failed to load LightGBM model for SHAP: %s", exc)

        # 2. Fallback to KernelExplainer wrapping the actual ONNX Runtime model
        if self._ml_service.model_available and self._ml_service.session is not None:
            try:
                n_features = len(self._ml_service.feature_order)
                baseline = np.zeros((1, n_features), dtype=self._ml_service.input_dtype)

                def _onnx_predict_fn(matrix: np.ndarray) -> np.ndarray:
                    probs = []
                    for row in matrix:
                        arr = row.reshape(1, -1).astype(self._ml_service.input_dtype)
                        outputs = self._ml_service.session.run(  # type: ignore[union-attr]
                            None, {self._ml_service.input_name: arr}
                        )
                        probs.append(self._ml_service._extract_probability(outputs))
                    return np.array(probs, dtype=np.float32)

                self._kernel_explainer = shap.KernelExplainer(_onnx_predict_fn, baseline)
                self._explainer_mode = "onnx_kernel_explainer"
                logger.info("Initialized SHAP KernelExplainer over ONNX model")
                return
            except Exception as exc:
                logger.warning("Failed to initialize ONNX SHAP KernelExplainer: %s", exc)

        self._explainer_mode = "unavailable"

    def start(self) -> None:
        """Start the background worker thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._worker_loop, name="shap-worker", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Signal the worker thread to drain and exit cleanly."""
        if not self._running:
            return
        self._running = False
        self._queue.put(None)
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def enqueue(self, job: ShapJob) -> bool:
        """Push a transaction explanation job onto the async worker queue."""
        if not get_settings().SHAP_ENABLED:
            return False
        if not self._running:
            self.start()
        try:
            self._queue.put_nowait(job)
            return True
        except queue.Full:
            logger.warning("SHAP worker queue full; dropping job for %s", job.tx_id)
            return False

    def wait_until_empty(self, timeout: float = 3.0) -> None:
        """Block until all currently queued jobs finish (useful for tests/shutdown)."""
        deadline = threading.Event()
        # Queue.join() has no timeout; poll briefly in small increments
        import time

        end = time.monotonic() + timeout
        while not self._queue.empty() and time.monotonic() < end:
            deadline.wait(0.02)
        if self._queue.unfinished_tasks > 0 and time.monotonic() < end:
            while self._queue.unfinished_tasks > 0 and time.monotonic() < end:
                deadline.wait(0.02)

    def _worker_loop(self) -> None:
        while True:
            job = self._queue.get()
            try:
                if job is None:
                    break
                self.process_job(job)
            except Exception as exc:
                logger.warning("SHAP worker failed job: %s", exc)
            finally:
                self._queue.task_done()

    def compute_top_three(self, features: Dict[str, float]) -> tuple[List[Dict[str, Any]], float]:
        """Compute SHAP values using the trained model & preprocessing, returning top 3."""
        if self._explainer_mode == "unavailable":
            return [], 0.0

        tensor = self._ml_service._preprocess_features(features)
        feature_names = self._ml_service.feature_order

        if self._tree_explainer is not None:
            shap_vals = self._tree_explainer.shap_values(tensor)
            if isinstance(shap_vals, list):
                values = np.asarray(shap_vals[-1]).ravel()
            else:
                values = np.asarray(shap_vals).ravel()
            ev = self._tree_explainer.expected_value
            base_val = float(ev[-1] if isinstance(ev, (list, np.ndarray)) else ev)
        elif self._kernel_explainer is not None:
            shap_vals = self._kernel_explainer.shap_values(tensor, nsamples=64, silent=True)
            values = np.asarray(shap_vals).ravel()
            ev = self._kernel_explainer.expected_value
            base_val = float(ev[0] if isinstance(ev, (list, np.ndarray)) else ev)
        else:
            return [], 0.0

        contributions: List[Dict[str, Any]] = []
        for idx, name in enumerate(feature_names):
            if idx >= len(values):
                break
            sval = round(float(values[idx]), 4)
            contributions.append({
                "feature": name,
                "label": _FEATURE_LABELS.get(name, name),
                "value": round(float(features.get(name, 0.0)), 4),
                "shap_value": sval,
                "direction": "risk_up" if sval >= 0 else "risk_down",
            })

        contributions.sort(key=lambda item: abs(item["shap_value"]), reverse=True)
        return contributions[:3], round(base_val, 4)

    def process_job(self, job: ShapJob) -> None:
        """Compute top-3 SHAP attributions and persist to Redis & DB."""
        top_three, base_val = self.compute_top_three(job.features)
        settings = get_settings()

        shap_payload = {
            "tx_id": job.tx_id,
            "base_value": base_val,
            "prediction_score": round(job.prediction_score, 4),
            "model_version": settings.ML_MODEL_VERSION,
            "explainer_mode": self._explainer_mode,
            "top_features": top_three,
        }
        get_redis_service().store_txn_shap(job.tx_id, shap_payload)

        factory = (
            sessionmaker(autocommit=False, autoflush=False, bind=job.db_bind)
            if job.db_bind is not None
            else SessionLocal
        )
        db = factory()
        try:
            existing = (
                db.query(ShapExplanation)
                .filter(ShapExplanation.tx_id == job.tx_id)
                .first()
            )
            if existing is None:
                record = ShapExplanation(
                    tx_id=job.tx_id,
                    top_features=top_three,
                    base_value=base_val,
                    prediction_score=round(job.prediction_score, 4),
                    model_version=f"{settings.ML_MODEL_VERSION}:{self._explainer_mode}",
                )
                db.add(record)
                db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("Async SHAP DB persistence failed for %s: %s", job.tx_id, exc)
        finally:
            db.close()


_shap_worker: Optional[ShapBackgroundWorker] = None


def get_shap_worker() -> ShapBackgroundWorker:
    """Return singleton ShapBackgroundWorker instance."""
    global _shap_worker
    if _shap_worker is None:
        _shap_worker = ShapBackgroundWorker()
    return _shap_worker
