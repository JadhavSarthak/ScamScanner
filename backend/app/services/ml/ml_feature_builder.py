"""Phase 11: Dedicated 12-Feature ML Feature Builder with Provenance & Non-Fabrication."""

import json
from datetime import timezone
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.database.models import MerchantRegistry, TransactionTelemetry
from app.schemas.transaction_velocity import (
    TransactionDirection,
    TransactionEventRequest,
)
from app.schemas.telemetry import FeatureVectorResponse, TransactionTelemetryRequest
from app.services.vpa.brand_detector import detect_brand_impersonation
from app.services.telemetry.device_intelligence import (
    check_and_record_user_vpa,
    compute_is_odd_hour_tz,
    compute_sim_changed_24h,
    evaluate_device_for_transaction,
)
from app.services.ml.ml_service import (
    DEFAULT_FEATURE_ORDER,
    OnnxMLService,
    compute_intent_source_risk,
    get_ml_service,
)
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.velocity.transaction_velocity import (
    TransactionVelocityService,
    get_transaction_velocity_service,
)
from app.services.intelligence.vpa_reputation_engine import lookup_vpa_reputation

logger = get_logger(__name__)


def collect_and_score_transaction_telemetry(
    db: Session,
    user_id: str,
    payload: TransactionTelemetryRequest,
    redis_service: RedisIntelligenceService,
    velocity_service: Optional[TransactionVelocityService] = None,
    ml_service: Optional[OnnxMLService] = None,
) -> Tuple[str, Optional[FeatureVectorResponse]]:
    """Collect exact 12 ML features from real telemetry & run ONNX only if complete.

    Returns (status_code, response_or_none) where status_code is:
    'ok', 'rate_limited', 'duplicate', or 'forbidden_device'.
    """
    settings = get_settings()
    if not redis_service.check_rate_limit(
        bucket=f"telemetry:{user_id}",
        limit=settings.FORUM_RATE_LIMIT_PER_MIN,
        window_sec=60,
    ):
        return "rate_limited", None

    # Prevent duplicate transaction telemetry
    existing = (
        db.query(TransactionTelemetry)
        .filter(TransactionTelemetry.transaction_id == payload.transaction_id)
        .first()
    )
    if existing is not None:
        return "duplicate", None

    # 1. Device intelligence (ownership checked)
    dev_status, is_new_device, dev_tx_count = evaluate_device_for_transaction(
        db=db,
        user_id=user_id,
        device_id=payload.device_id,
        reference_dt=payload.transaction_timestamp,
    )
    if dev_status == "forbidden":
        return "forbidden_device", None

    # 2. SIM-change intelligence (never inferred from device/browser)
    sim_changed_24h = compute_sim_changed_24h(
        db=db, user_id=user_id, reference_dt=payload.transaction_timestamp
    )

    # 3. Per-user VPA history (sender and receiver kept separate)
    _ = check_and_record_user_vpa(db, user_id, payload.sender_vpa, role="SENDER")
    is_new_vpa = check_and_record_user_vpa(
        db, user_id, payload.receiver_vpa, role="RECEIVER"
    )

    # 4. Odd-hour detection using configured timezone (Asia/Kolkata default)
    is_odd_hour = compute_is_odd_hour_tz(payload.transaction_timestamp)

    # 5. Velocity features (reusing Phase 3)
    vel_svc = velocity_service or get_transaction_velocity_service()
    ts_epoch = (
        payload.transaction_timestamp.timestamp()
        if payload.transaction_timestamp.tzinfo
        else payload.transaction_timestamp.replace(tzinfo=timezone.utc).timestamp()
    )
    vel_rec = vel_svc.record_transaction(
        TransactionEventRequest(
            transaction_id=payload.transaction_id,
            sender_vpa=payload.sender_vpa,
            receiver_vpa=payload.receiver_vpa,
            amount=payload.amount,
            direction=TransactionDirection.OUTBOUND,
            event_timestamp=ts_epoch,
            source_identifier=payload.intent_source,
        )
    )
    vf = vel_rec.velocity_features

    # 6. Brand similarity (reusing Phase 2C, scaled [0, 1])
    brand_res = detect_brand_impersonation(payload.receiver_vpa)
    brand_sim_0_1 = round(max(0.0, min(1.0, brand_res.similarity_score / 100.0)), 4)

    # 7. Merchant verification (reusing Phase 2D + MerchantRegistry)
    reputation, _ = lookup_vpa_reputation(db, payload.receiver_vpa, redis_service)
    merchant_row = (
        db.query(MerchantRegistry)
        .filter(
            MerchantRegistry.vpa == payload.receiver_vpa,
            MerchantRegistry.source_verified.is_(True),
        )
        .first()
    )
    is_verified_merchant = (
        1.0 if (reputation.source_verified or merchant_row is not None) else 0.0
    )

    is_collect_or_mandate = (
        1.0 if payload.intent_type.strip().upper() in ("COLLECT", "MANDATE") else 0.0
    )
    passthrough_delta = (
        float(vf.inbound_to_outbound_delta_sec)
        if vf.inbound_to_outbound_delta_sec is not None
        else 3600.0
    )

    # Assemble exact 12-feature map (preserving None for missing telemetry)
    features_with_optionals: Dict[str, Optional[float]] = {
        "amount": float(payload.amount),
        "is_new_vpa": is_new_vpa,
        "vpa_brand_similarity_score": brand_sim_0_1,
        "is_collect_or_mandate": is_collect_or_mandate,
        "intent_source_risk": compute_intent_source_risk(payload.intent_source),
        "txns_last_60s": float(vf.txns_last_60s),
        "unique_receivers_60s": float(vf.unique_receivers_60s),
        "passthrough_delta_sec": min(3600.0, max(0.0, passthrough_delta)),
        "is_odd_hour": is_odd_hour,
        "sim_changed_24h": sim_changed_24h,
        "is_new_device": is_new_device,
        "is_verified_merchant": is_verified_merchant,
    }

    provenance: Dict[str, str] = {
        "amount": "transaction_payload",
        "is_new_vpa": "user_vpa_history:RECEIVER",
        "vpa_brand_similarity_score": "brand_detector",
        "is_collect_or_mandate": "upi_intent_type",
        "intent_source_risk": "intent_source_map",
        "txns_last_60s": "transaction_velocity_redis",
        "unique_receivers_60s": "transaction_velocity_redis",
        "passthrough_delta_sec": (
            "transaction_velocity_redis"
            if vf.inbound_to_outbound_delta_sec is not None
            else "explicit_no_inbound_sentinel_3600"
        ),
        "is_odd_hour": f"timezone:{settings.DEFAULT_TIMEZONE}",
        "sim_changed_24h": "sim_change_records" if sim_changed_24h is not None else "missing",
        "is_new_device": "device_records" if is_new_device is not None else "missing",
        "is_verified_merchant": "vpa_reputation_and_merchant_registry",
    }

    missing_features = [k for k in DEFAULT_FEATURE_ORDER if features_with_optionals[k] is None]

    active_ml = ml_service or get_ml_service()
    complete_features = (
        {k: float(v) for k, v in features_with_optionals.items() if v is not None}
        if not missing_features
        else None
    )
    ml_summary = active_ml.score_pipeline_features(complete_features, missing_features)

    record = TransactionTelemetry(
        transaction_id=payload.transaction_id,
        user_id=user_id,
        device_id=payload.device_id,
        sender_vpa=payload.sender_vpa,
        receiver_vpa=payload.receiver_vpa,
        amount=payload.amount,
        intent_source=payload.intent_source,
        transaction_timestamp=payload.transaction_timestamp.isoformat(),
        features_json=features_with_optionals,
        missing_features=missing_features,
        feature_provenance=provenance,
        ml_status=ml_summary.status,
        fraud_probability=ml_summary.fraud_probability,
        predicted_class=ml_summary.predicted_class,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    # Cache feature snapshot in Redis (best-effort)
    client = redis_service._client
    if client is not None:
        try:
            client.set(
                f"telemetry:features:{payload.transaction_id}",
                json.dumps(
                    {
                        "transaction_id": payload.transaction_id,
                        "user_id": user_id,
                        "ml_status": ml_summary.status,
                        "missing_features": missing_features,
                    }
                ),
                ex=300,
            )
        except Exception:
            pass

    return (
        "ok",
        FeatureVectorResponse(
            transaction_id=payload.transaction_id,
            user_id=user_id,
            feature_order=list(DEFAULT_FEATURE_ORDER),
            features=features_with_optionals,
            missing_features=missing_features,
            feature_provenance=provenance,
            ml_status=ml_summary.status,
            model_version=ml_summary.model_version,
            fraud_probability=ml_summary.fraud_probability,
            predicted_class=ml_summary.predicted_class,
            inference_ms=ml_summary.inference_ms,
            device_transaction_count=dev_tx_count,
            created_at=record.created_at,
        ),
    )


def get_telemetry_features_for_user(
    db: Session,
    transaction_id: str,
    user_id: str,
) -> Tuple[str, Optional[FeatureVectorResponse]]:
    """Retrieve stored 12-feature telemetry vector with strict owner check."""
    record = (
        db.query(TransactionTelemetry)
        .filter(TransactionTelemetry.transaction_id == transaction_id)
        .first()
    )
    if record is None:
        return "not_found", None
    if record.user_id != user_id:
        return "forbidden", None

    return (
        "ok",
        FeatureVectorResponse(
            transaction_id=record.transaction_id,
            user_id=record.user_id,
            feature_order=list(DEFAULT_FEATURE_ORDER),
            features=record.features_json,
            missing_features=record.missing_features,
            feature_provenance=record.feature_provenance,
            ml_status=record.ml_status,
            model_version=get_settings().ML_MODEL_VERSION,
            fraud_probability=record.fraud_probability,
            predicted_class=record.predicted_class,
            created_at=record.created_at,
        ),
    )
