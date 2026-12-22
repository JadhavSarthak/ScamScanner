"""Phase 3: Behavioral Money-Mule Pattern Detection service."""

from typing import List, Optional

from app.schemas.transaction_velocity import MuleRiskResult, VelocityFeatures
from app.services.velocity.transaction_velocity import (
    TransactionVelocityService,
    get_transaction_velocity_service,
)


def assess_mule_risk(
    vpa: str,
    velocity_service: Optional[TransactionVelocityService] = None,
    now_ts: Optional[float] = None,
) -> MuleRiskResult:
    """Compute explainable behavioral mule-risk indicators from sliding-window velocity.

    Does NOT assume rapid transfers prove money laundering and never freezes accounts.
    """
    svc = velocity_service or get_transaction_velocity_service()
    features: VelocityFeatures = svc.get_velocity_features(vpa, now_ts=now_ts)

    score = 0.0
    indicators: List[str] = []
    explanations: List[str] = []

    # 1. Rapid outbound burst in 60s
    if features.txns_last_60s >= 5:
        indicators.append("HIGH_TRANSACTION_VELOCITY_60S")
        explanations.append(
            f"Observed {features.txns_last_60s} outbound transactions within 60 seconds."
        )
        score += 0.25
    elif features.txns_last_60s >= 3:
        indicators.append("ELEVATED_TRANSACTION_VELOCITY_60S")
        explanations.append(
            f"Observed {features.txns_last_60s} outbound transactions within 60 seconds."
        )
        score += 0.12

    # 2. Unusual 5-minute frequency
    if features.txns_last_5m >= 10:
        indicators.append("UNUSUAL_5M_FREQUENCY")
        explanations.append(
            f"High 5-minute outbound volume ({features.txns_last_5m} transactions)."
        )
        score += 0.15

    # 3. High receiver fan-out
    if features.unique_receivers_60s >= 3:
        indicators.append("HIGH_RECEIVER_FAN_OUT")
        explanations.append(
            f"Funds dispersed to {features.unique_receivers_60s} distinct receivers in 60 seconds."
        )
        score += 0.25

    # 4. Rapid inbound-to-outbound forwarding
    if (
        features.inbound_to_outbound_delta_sec is not None
        and features.inbound_to_outbound_delta_sec < 60.0
        and features.amount_forwarding_ratio is not None
        and features.amount_forwarding_ratio >= 0.80
    ):
        indicators.append("RAPID_INBOUND_TO_OUTBOUND_FORWARDING")
        explanations.append(
            f"Forwarded {features.amount_forwarding_ratio * 100:.0f}% of recent inbound funds "
            f"within {features.inbound_to_outbound_delta_sec:.1f}s."
        )
        score += 0.30

    # 5. Repeated rapid forwarding (same receiver & amount)
    if features.repeated_transaction_count_5m >= 2:
        indicators.append("REPEATED_RAPID_FORWARDING")
        explanations.append(
            f"Detected {features.repeated_transaction_count_5m} repeated outbound transfer patterns in 5 minutes."
        )
        score += 0.20

    final_score = round(max(0.0, min(1.0, score)), 4)

    if final_score >= 0.70:
        classification = "HIGH"
    elif final_score >= 0.40:
        classification = "MEDIUM"
    else:
        classification = "LOW"

    if not explanations:
        explanations.append("No anomalous velocity or money-mule patterns observed.")

    return MuleRiskResult(
        vpa=features.vpa,
        mule_risk_score=final_score,
        risk_classification=classification,
        triggered_indicators=indicators,
        velocity_features=features,
        explanations=explanations,
        is_confirmed_fraud=False,
    )
