"""Central Risk Decision Engine combining Firewall, Redis Intelligence, Velocity, and ONNX ML."""

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.database.models import TransactionRecord
from app.schemas.analyze import (
    AnalyzeRequest,
    AnalyzeResponse,
    FirewallResult,
    InterventionDetail,
    MLPredictionSummary,
    RiskTier,
    VelocityMetrics,
)
from app.services.fraud.firewall import run_firewall
from app.services.ml.ml_service import OnnxMLService, build_feature_vector
from app.services.infrastructure.redis_service import RedisIntelligenceService

logger = get_logger(__name__)


def _compute_heuristic_score(
    features: Dict[str, float],
    firewall: FirewallResult,
    velocity: VelocityMetrics,
) -> float:
    """Fallback calibrated score used ONLY when the ONNX model is unavailable."""
    score = 0.08
    if features["is_new_vpa"]:
        score += 0.08
    if features["amount"] >= 10000:
        score += 0.12
    if features["amount"] >= 50000:
        score += 0.10
    if features["is_collect_or_mandate"]:
        score += 0.22
    if features["intent_source_risk"] >= 0.65:
        score += 0.15
    if features["sim_changed_24h"] and features["is_new_device"]:
        score += 0.45
    elif features["sim_changed_24h"] or features["is_new_device"]:
        score += 0.18
    if features["is_odd_hour"]:
        score += 0.14
    if firewall.homoglyph_detected:
        score += 0.28
    if firewall.deceptive_pn:
        score += 0.25
    if any(flag.startswith("BRAND_IMPERSONATION:") for flag in firewall.flags):
        score += 0.35
    if "SUSPICIOUS_REPUTATION" in firewall.flags:
        score += 0.20
    if velocity.is_mule_hopper or velocity.is_frozen:
        score += 0.55

    return round(max(0.0, min(1.0, score)), 4)


def _compute_non_ml_rule_adjustment(firewall: FirewallResult) -> float:
    """Compute additive adjustment ONLY for signals outside the ML feature vector.

    Prevents double-counting features already scored by the ONNX model
    (amount, is_new_vpa, brand_similarity, collect/mandate, intent_source_risk,
    velocity, odd_hour, sim_swap, new_device).
    """
    adj = 0.0
    if firewall.deceptive_pn:
        adj += 0.15
    if "SUSPICIOUS_REPUTATION" in firewall.flags:
        adj += 0.15
    if any(f.startswith("NON_INR_CURRENCY:") for f in firewall.flags):
        adj += 0.15
    return round(adj, 4)


def _collect_reasons(
    firewall: FirewallResult,
    velocity: VelocityMetrics,
    features: Dict[str, float],
    is_blacklisted: bool,
) -> List[str]:
    reasons: List[str] = []
    if is_blacklisted:
        reasons.append("Payee VPA is listed on the crowdsourced scam blacklist.")
    if velocity.is_frozen:
        reasons.append(
            "Payee VPA is flagged in local threat intelligence due to mule-hopping velocity (advisory containment; no bank account modified)."
        )
    if velocity.is_mule_hopper:
        reasons.append(
            f"Rapid multi-receiver dispersion detected ({velocity.unique_receivers_60s} distinct receivers in 60s)."
        )
    if firewall.blocked_by_firewall:
        reasons.append(
            f"Client-side intervention recommended: block {firewall.intent_type.upper()} intent from untrusted context."
        )
    if firewall.homoglyph_detected:
        reasons.append("Unicode/leetspeak homoglyph spoofing detected in VPA.")
    if firewall.deceptive_pn:
        reasons.append("Payee display name (pn) is potentially deceptive or spoofs a brand.")
    if firewall.matched_brand and any(
        f.startswith("BRAND_IMPERSONATION:") for f in firewall.flags
    ):
        reasons.append(
            f"VPA impersonates '{firewall.matched_brand}' ({firewall.brand_similarity:.0f}% similarity)."
        )
    if "SUSPICIOUS_REPUTATION" in firewall.flags:
        reasons.append("Temporary warning indicator present on VPA reputation.")
    if features["sim_changed_24h"] and features["is_new_device"]:
        reasons.append("High-risk account takeover signal: New Device + SIM Swap < 24h.")
    if features["is_odd_hour"]:
        reasons.append("Unusual late-night transaction window (00:00-05:00 IST).")
    if not reasons:
        reasons.append("No anomalous fraud signals detected.")
    return reasons


def evaluate_transaction(
    request: AnalyzeRequest,
    redis_service: RedisIntelligenceService,
    ml_service: OnnxMLService,
    db: Optional[Session] = None,
) -> Tuple[AnalyzeResponse, Dict[str, float]]:
    """Run the 4-layer risk evaluation pipeline without double-counting evidence."""
    start_ns = time.perf_counter_ns()
    settings = get_settings()

    # Layer 1: Deterministic Firewall (including Redis VPA reputation check)
    firewall, parsed_amount = run_firewall(
        upi_uri=request.upi_uri,
        vpa=request.vpa,
        intent_source=request.intent_source,
        redis_service=redis_service,
    )
    amount = request.amount if request.amount is not None else (parsed_amount or 0.0)
    target_vpa = firewall.parsed_vpa

    # Layer 2: Redis Blacklist & 60s Sliding-Window Velocity
    is_blacklisted = redis_service.is_vpa_blacklisted(target_vpa)
    velocity = redis_service.record_and_get_velocity(
        sender_vpa=request.sender_vpa,
        receiver_vpa=target_vpa,
        amount=amount,
    )

    # Layer 3: Feature Engineering & ONNX Inference
    features = build_feature_vector(
        request=request,
        amount=amount,
        firewall=firewall,
        velocity=velocity,
    )
    ml_score, ml_prediction, ml_latency_ms, ml_available = ml_service.predict(features)

    # Layer 4: Transparent Score Combination (no double-counting)
    if ml_score is not None:
        non_ml_adj = _compute_non_ml_rule_adjustment(firewall)
        combined_score = min(1.0, round(ml_score + non_ml_adj, 4))
        scoring_mode = "onnx_ml_plus_non_ml_rules"
    else:
        non_ml_adj = 0.0
        combined_score = _compute_heuristic_score(features, firewall, velocity)
        scoring_mode = "heuristic_fallback"

    # Deterministic policy overrides
    override_reason: Optional[str] = None
    override_floor = 0.0
    if is_blacklisted:
        override_reason = "BLACKLISTED_VPA"
        override_floor = 0.96
    elif velocity.is_mule_hopper or velocity.is_frozen:
        override_reason = "MULE_VELOCITY_OR_CONTAINMENT"
        override_floor = 0.90
    elif firewall.blocked_by_firewall:
        override_reason = "UNTRUSTED_COLLECT_OR_MANDATE_INTENT"
        override_floor = 0.88

    override_applied = override_reason is not None
    final_score = max(combined_score, override_floor) if override_applied else combined_score

    # Risk-Tiered Advisory Intervention Mapping
    if override_applied or final_score > settings.RISK_HIGH_THRESHOLD:
        risk_level = RiskTier.HIGH
        decision = "BLOCK_RECOMMENDED"
        intervention = InterventionDetail(type="HIGH_RISK_WARNING", cooling_seconds=14400)
    elif final_score >= settings.RISK_LOW_THRESHOLD:
        risk_level = RiskTier.MEDIUM
        decision = "CHALLENGE_COOLING_PAUSE"
        intervention = InterventionDetail(type="COOLING_PAUSE_30S", cooling_seconds=30)
    else:
        risk_level = RiskTier.LOW
        decision = "ALLOW"
        intervention = InterventionDetail(type="NONE", cooling_seconds=0)

    rule_indicators = list(firewall.flags)
    if velocity.is_mule_hopper and "MULE_HOPPER_VELOCITY" not in rule_indicators:
        rule_indicators.append("MULE_HOPPER_VELOCITY")

    score_breakdown: Dict[str, Any] = {
        "scoring_mode": scoring_mode,
        "ml_probability": round(ml_score, 4) if ml_score is not None else None,
        "non_ml_rule_adjustment": non_ml_adj,
        "override_applied": override_applied,
        "override_reason": override_reason,
        "final_score": round(final_score, 4),
    }

    reasons = _collect_reasons(firewall, velocity, features, is_blacklisted)
    latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
    transaction_id = (
        request.transaction_id.strip()
        if request.transaction_id and request.transaction_id.strip()
        else f"TXN_{uuid.uuid4().hex[:10].upper()}"
    )

    redis_service.store_txn_risk(
        transaction_id,
        {
            "transaction_id": transaction_id,
            "vpa": target_vpa,
            "risk_score": round(final_score, 4),
            "risk_level": risk_level.value,
            "decision": decision,
            "intervention": intervention.model_dump(),
            "rule_indicators": rule_indicators,
            "score_breakdown": score_breakdown,
        },
    )

    if db is not None:
        try:
            existing = (
                db.query(TransactionRecord)
                .filter(TransactionRecord.tx_id == transaction_id)
                .first()
            )
            if existing is None:
                record = TransactionRecord(
                    tx_id=transaction_id,
                    vpa=target_vpa,
                    sanitized_pn=firewall.sanitized_pn,
                    amount=amount,
                    intent_type=firewall.intent_type,
                    intent_source=request.intent_source,
                    risk_score=final_score,
                    risk_tier=risk_level.value,
                    firewall_flags=rule_indicators,
                    ml_score=ml_score,
                    latency_ms=latency_ms,
                )
                db.add(record)
                db.commit()
        except Exception as exc:
            db.rollback()
            logger.warning("Failed to persist TransactionRecord %s: %s", transaction_id, exc)

    response = AnalyzeResponse(
        transaction_id=transaction_id,
        risk_score=round(final_score, 4),
        risk_level=risk_level,
        decision=decision,
        reasons=reasons,
        ml_prediction=MLPredictionSummary(
            fraud_probability=round(ml_score, 4) if ml_score is not None else None,
            predicted_class=ml_prediction,
            latency_ms=ml_latency_ms,
            model_available=ml_available,
        ),
        intervention=intervention,
        explanation_status="PENDING" if settings.SHAP_ENABLED else "DISABLED",
        is_blacklisted=is_blacklisted,
        rule_indicators=rule_indicators,
        score_breakdown=score_breakdown,
        firewall=firewall,
        velocity=velocity,
        latency_ms=latency_ms,
        analyzed_at=datetime.now(timezone.utc),
    )
    return response, features
