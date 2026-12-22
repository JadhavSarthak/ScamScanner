"""Phase 2E: Integrated Deterministic Fraud Firewall combining Phases 2A-2D."""

import time
import uuid
from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.fraud_firewall import (
    FirewallDecision,
    FirewallRiskLevel,
    FraudFirewallRequest,
    FraudFirewallResponse,
    MlInferenceSummary,
)
from app.schemas.gemini_intelligence import (
    GeminiAnalysisStatus,
    GeminiRiskAssessment,
    GeminiVpaIntelligenceResponse,
)
from app.schemas.transaction_velocity import MuleRiskResult
from app.schemas.upi_parser import UpiIntentType
from app.schemas.vpa_reputation import VpaClassification, VpaReputationLookupResponse
from app.services.gemini.gemini_service import analyze_unknown_vpa
from app.services.ml.ml_service import (
    OnnxMLService,
    build_12_features_from_pipeline,
    get_ml_service,
)
from app.services.velocity.mule_detection import assess_mule_risk
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.ml.shap_service import ShapJob, get_shap_worker
from app.services.vpa.upi_parser import parse_upi_uri_strict
from app.services.intelligence.vpa_reputation_engine import lookup_vpa_reputation

logger = get_logger(__name__)

_UNTRUSTED_SOURCES = ("whatsapp", "sms", "telegram", "browser", "chrome_dom", "email", "unverified")


def _is_untrusted_source(intent_source: str) -> bool:
    src = intent_source.lower()
    return any(token in src for token in _UNTRUSTED_SOURCES)


def evaluate_fraud_firewall(
    request: FraudFirewallRequest,
    db: Session,
    redis_service: RedisIntelligenceService,
    ml_service: Optional[OnnxMLService] = None,
) -> FraudFirewallResponse:
    """Run integrated deterministic firewall rules + optional 12-feature ONNX ML scoring."""
    start_ns = time.perf_counter_ns()
    settings = get_settings()

    # 1. Phase 2A + 2B + 2C via UPI URI Parser
    parsed_upi = parse_upi_uri_strict(request.upi_uri)
    vpa_validation = parsed_upi.vpa_validation
    brand_analysis = parsed_upi.brand_analysis

    triggered_rules: List[str] = []
    risk_indicators: List[str] = []
    explanations: List[str] = []
    score = 0.0
    force_block = False

    # Rule 1: Malformed UPI URI
    if any(w.startswith("MALFORMED_UPI_URI") for w in parsed_upi.warnings) or (
        parsed_upi.intent_type == UpiIntentType.UNKNOWN
    ):
        triggered_rules.append("MALFORMED_UPI_URI")
        risk_indicators.append("MALFORMED_UPI_URI")
        explanations.append("UPI URI structure or scheme is malformed.")
        score += 0.45
        force_block = True

    # Rule 2: Missing or Invalid VPA
    if "MISSING_PAYEE_VPA" in parsed_upi.warnings:
        triggered_rules.append("MISSING_PAYEE_VPA")
        risk_indicators.append("MISSING_PAYEE_VPA")
        explanations.append("Payee VPA (pa) is missing from the UPI URI.")
        score += 0.45
        force_block = True
    elif vpa_validation is not None and not vpa_validation.syntactically_valid:
        triggered_rules.append("INVALID_VPA")
        risk_indicators.append("INVALID_VPA")
        explanations.append("Payee VPA failed syntactic validation.")
        score += 0.40
        force_block = True

    # Rule 3: Suspicious Payment Intent (COLLECT / MANDATE) + Context
    if parsed_upi.intent_type in (UpiIntentType.COLLECT, UpiIntentType.MANDATE):
        triggered_rules.append("SUSPICIOUS_PAYMENT_INTENT")
        risk_indicators.append(f"INTENT_{parsed_upi.intent_type.value}")
        if _is_untrusted_source(request.intent_source):
            triggered_rules.append("UNTRUSTED_CONTEXT_COLLECT_OR_MANDATE")
            risk_indicators.append("UNTRUSTED_INTENT_SOURCE")
            explanations.append(
                f"{parsed_upi.intent_type.value} request originated from untrusted source '{request.intent_source}'."
            )
            score += 0.40
            force_block = True
        else:
            explanations.append(
                f"{parsed_upi.intent_type.value} request requires extra user verification."
            )
            score += 0.20

    # Rule 4: Unicode Lookalikes & Invisible Characters (Phase 2B)
    if vpa_validation is not None and vpa_validation.unicode_risk_indicators:
        lookalike_flags = [
            f
            for f in vpa_validation.unicode_risk_indicators
            if f != "MIXED_SCRIPT_DETECTED"
        ]
        if lookalike_flags:
            triggered_rules.append("UNICODE_LOOKALIKE_DETECTED")
            risk_indicators.extend(lookalike_flags)
            explanations.append(
                "Unicode security anomalies (lookalikes, zero-width, or normalization mismatch) detected in VPA."
            )
            score += 0.35

        # Rule 5: Mixed-Script Identifier
        if vpa_validation.mixed_script_detected:
            triggered_rules.append("MIXED_SCRIPT_IDENTIFIER")
            risk_indicators.append("MIXED_SCRIPT_DETECTED")
            explanations.append("VPA mixes multiple Unicode scripts (e.g., Latin + Cyrillic/Greek).")
            score += 0.25

    # Rule 6: Brand Impersonation & Similarity (Phase 2C)
    if brand_analysis is not None:
        if brand_analysis.status == "HIGH_SIMILARITY_SUSPICIOUS":
            triggered_rules.append("HIGH_BRAND_SIMILARITY_IMPERSONATION")
            risk_indicators.extend(brand_analysis.risk_indicators)
            explanations.append(
                f"High impersonation similarity to '{brand_analysis.matched_brand}' ({brand_analysis.similarity_score:.1f}%)."
            )
            score += 0.30
        elif brand_analysis.status == "BRAND_SIMILARITY_DETECTED":
            triggered_rules.append("BRAND_SIMILARITY_NOTICE")
            risk_indicators.extend(brand_analysis.risk_indicators)
            explanations.append(
                f"VPA resembles '{brand_analysis.matched_brand}', though similarity alone does not prove fraud."
            )
            score += 0.10

    # Rule 7: Phase 2D Redis & Supabase VPA Reputation Lookup (only once per valid VPA)
    reputation: Optional[VpaReputationLookupResponse] = None
    if parsed_upi.fields.pa and vpa_validation is not None and vpa_validation.syntactically_valid:
        reputation, _ = lookup_vpa_reputation(db, parsed_upi.fields.pa, redis_service)
        if not reputation.redis_available:
            risk_indicators.append("REDIS_UNAVAILABLE_FALLBACK")
        if not reputation.supabase_available:
            risk_indicators.append("SUPABASE_UNAVAILABLE_DEGRADED")

        if reputation.is_blacklisted or reputation.classification == VpaClassification.REPORTED_SCAM:
            triggered_rules.append("CONFIRMED_BLACKLIST_MATCH")
            risk_indicators.append("CONFIRMED_BLACKLIST_MATCH")
            explanations.append("Payee VPA matches a confirmed scam/blacklist record.")
            score = max(score, 0.95)
            force_block = True
        elif (
            reputation.classification == VpaClassification.SUSPICIOUS
            or reputation.community_report_count > 0
        ):
            triggered_rules.append("COMMUNITY_SCAM_REPORTS")
            risk_indicators.append("COMMUNITY_SCAM_REPORTS")
            explanations.append(
                f"Payee VPA has {reputation.community_report_count} unverified community report(s); community reports alone do not prove fraud."
            )
            score += 0.25
        elif reputation.classification == VpaClassification.VERIFIED_SOURCE_RECORD:
            triggered_rules.append("VERIFIED_SOURCE_RECORD_PRESENT")
            risk_indicators.append("VERIFIED_SOURCE_RECORD")
            explanations.append(
                "VPA has a verified source record, but deterministic security checks still apply."
            )
        else:
            triggered_rules.append("UNKNOWN_VPA")
            explanations.append(
                "VPA has no prior reputation record (UNKNOWN); unknown does not imply fraud."
            )

    transaction_intelligence: Optional[MuleRiskResult] = None
    if request.sender_vpa:
        transaction_intelligence = assess_mule_risk(request.sender_vpa)

    # 7b. Secondary Gemini AI VPA Investigation (unknown/unverified VPAs only; never overrides blocks)
    gemini_intelligence: Optional[GeminiVpaIntelligenceResponse] = None
    should_query_gemini = (
        settings.GEMINI_ENABLED
        and not force_block
        and bool(parsed_upi.fields.pa)
        and vpa_validation is not None
        and vpa_validation.syntactically_valid
        and (
            reputation is None
            or (
                not reputation.is_blacklisted
                and not reputation.source_verified
                and reputation.classification
                not in (
                    VpaClassification.VERIFIED_SOURCE_RECORD,
                    VpaClassification.REPORTED_SCAM,
                )
            )
        )
    )
    if should_query_gemini and parsed_upi.fields.pa:
        try:
            gemini_intelligence = analyze_unknown_vpa(
                parsed_upi.fields.pa,
                context={
                    "intent_type": parsed_upi.intent_type.value,
                    "intent_source": request.intent_source,
                    "amount": request.amount,
                    "payee_name": parsed_upi.fields.pn,
                    "mc": parsed_upi.fields.mc,
                },
                db=db,
                redis_service=redis_service,
                reputation=reputation,
                brand_analysis=brand_analysis,
            )
            if (
                gemini_intelligence.analysis_status == GeminiAnalysisStatus.COMPLETED
                and gemini_intelligence.risk_assessment
                in (GeminiRiskAssessment.SUSPICIOUS, GeminiRiskAssessment.HIGH_RISK)
            ):
                triggered_rules.append("GEMINI_SECONDARY_RISK_INDICATOR")
                risk_indicators.append(f"GEMINI_{gemini_intelligence.risk_assessment.value}")
                brand_already_scored = (
                    brand_analysis is not None
                    and brand_analysis.status
                    in ("HIGH_SIMILARITY_SUSPICIOUS", "BRAND_SIMILARITY_DETECTED")
                )
                if gemini_intelligence.brand_impersonation and not brand_already_scored:
                    risk_indicators.append("GEMINI_BRAND_IMPERSONATION")
                if not (gemini_intelligence.brand_impersonation and brand_already_scored):
                    gemini_bump = (
                        0.40
                        if gemini_intelligence.risk_assessment == GeminiRiskAssessment.HIGH_RISK
                        else 0.28
                    )
                    score = min(0.79, score + gemini_bump)
                explanations.append(
                    f"Gemini secondary analysis ({gemini_intelligence.risk_assessment.value}): "
                    f"{gemini_intelligence.explanation}"
                )
        except Exception as exc:
            logger.warning("Gemini secondary check failed gracefully: %s", type(exc).__name__)
            risk_indicators.append("GEMINI_UNAVAILABLE_FALLBACK")

    # 8. Phase 10: 12-Feature ONNX LightGBM Inference (never fabricates missing features)
    active_ml = ml_service or get_ml_service()
    features_12, missing_features = build_12_features_from_pipeline(
        amount=request.amount,
        parsed_upi=parsed_upi,
        brand_analysis=brand_analysis,
        reputation=reputation,
        transaction_intel=transaction_intelligence,
        intent_source=request.intent_source,
        is_new_vpa=request.is_new_vpa,
        sim_changed_24h=request.sim_changed_24h,
        is_new_device=request.is_new_device,
        is_odd_hour=request.is_odd_hour,
    )
    ml_prediction: MlInferenceSummary = active_ml.score_pipeline_features(
        features_12, missing_features
    )

    if ml_prediction.status == "SCORED" and ml_prediction.fraud_probability is not None:
        ml_prob = ml_prediction.fraud_probability
        if ml_prob >= 0.75:
            risk_indicators.append("ML_HIGH_FRAUD_PROBABILITY")
        if not force_block:
            score = max(score, round((0.45 * score) + (0.55 * ml_prob), 4))
        explanations.append(
            f"ML LightGBM ONNX probability: {ml_prob:.4f} (class={ml_prediction.predicted_class})."
        )
    elif ml_prediction.status == "SKIPPED_MISSING_FEATURES":
        risk_indicators.append("ML_SKIPPED_MISSING_FEATURES")
    elif ml_prediction.status in ("MODEL_UNAVAILABLE", "INFERENCE_ERROR_FALLBACK"):
        risk_indicators.append("ML_UNAVAILABLE_FALLBACK")

    final_score = round(max(0.0, min(1.0, score)), 4)

    # Risk Level Mapping
    if final_score >= settings.FIREWALL_CRITICAL_THRESHOLD:
        risk_level = FirewallRiskLevel.CRITICAL
    elif final_score >= settings.FIREWALL_MEDIUM_THRESHOLD:
        risk_level = FirewallRiskLevel.HIGH
    elif final_score >= settings.FIREWALL_LOW_THRESHOLD:
        risk_level = FirewallRiskLevel.MEDIUM
    else:
        risk_level = FirewallRiskLevel.LOW

    # Firewall Decision Mapping (deterministic overrides & confirmed blacklist always win)
    if force_block or risk_level == FirewallRiskLevel.CRITICAL:
        decision = FirewallDecision.BLOCK
    elif risk_level in (FirewallRiskLevel.MEDIUM, FirewallRiskLevel.HIGH):
        decision = FirewallDecision.WARN
    else:
        decision = FirewallDecision.ALLOW

    tx_id = (
        request.transaction_id.strip()
        if request.transaction_id and request.transaction_id.strip()
        else f"TXN_{uuid.uuid4().hex[:10].upper()}"
    )

    explanation_status = "SKIPPED"
    if ml_prediction.status == "SCORED" and features_12 is not None:
        enqueued = get_shap_worker().enqueue(
            ShapJob(
                tx_id=tx_id,
                features=features_12,
                prediction_score=final_score,
                db_bind=db.get_bind(),
            )
        )
        explanation_status = "PENDING" if enqueued else "UNAVAILABLE"

    latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)

    logger.info(
        "Firewall+ML evaluated tx=%s level=%s decision=%s score=%.4f ml=%s latency_ms=%.3f",
        tx_id,
        risk_level.value,
        decision.value,
        final_score,
        ml_prediction.status,
        latency_ms,
    )

    return FraudFirewallResponse(
        transaction_id=tx_id,
        risk_score=final_score,
        risk_level=risk_level,
        firewall_decision=decision,
        triggered_rules=triggered_rules,
        risk_indicators=sorted(set(risk_indicators)),
        explanations=explanations,
        ml_prediction=ml_prediction,
        explanation_status=explanation_status,
        parsed_upi=parsed_upi,
        vpa_validation=vpa_validation,
        brand_analysis=brand_analysis,
        reputation=reputation,
        transaction_intelligence=transaction_intelligence,
        gemini_intelligence=gemini_intelligence,
        latency_ms=latency_ms,
        analyzed_at=datetime.now(timezone.utc),
    )
