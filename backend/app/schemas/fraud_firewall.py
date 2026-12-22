"""Pydantic schemas for Phase 2E: Integrated Deterministic Fraud Firewall."""

from datetime import datetime
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field

from app.schemas.brand_detector import BrandDetectionResult
from app.schemas.gemini_intelligence import GeminiVpaIntelligenceResponse
from app.schemas.transaction_velocity import MuleRiskResult
from app.schemas.upi_parser import UpiParseResponse
from app.schemas.vpa_reputation import VpaReputationLookupResponse
from app.schemas.vpa_validator import VpaValidationResult


class FirewallRiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FirewallDecision(str, Enum):
    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class FraudFirewallRequest(BaseModel):
    """Input payload for POST /api/v1/analyze."""

    upi_uri: str = Field(..., min_length=1, max_length=4096)
    transaction_id: Optional[str] = Field(default=None, max_length=64)
    amount: Optional[float] = Field(default=None, ge=0.0)
    intent_source: str = Field(default="unknown", max_length=128)
    sender_vpa: Optional[str] = Field(default=None, max_length=255)
    is_new_vpa: Optional[bool] = Field(
        default=None,
        description="Client/history signal: true if payer has never paid this VPA.",
    )
    sim_changed_24h: Optional[bool] = Field(
        default=None,
        description="Mobile telemetry: true if SIM swap detected in last 24h.",
    )
    is_new_device: Optional[bool] = Field(
        default=None,
        description="Mobile telemetry: true if unrecognized device fingerprint.",
    )
    is_odd_hour: Optional[bool] = Field(
        default=None,
        description="Optional override for odd-hour (00:00-05:00 IST) signal.",
    )


class MlInferenceSummary(BaseModel):
    """ONNX LightGBM inference result or explicit skip/fallback status."""

    status: str = "SKIPPED_MISSING_FEATURES"
    model_available: bool = False
    model_version: str = "upi_fraud_lightgbm_onnx"
    fraud_probability: Optional[float] = None
    predicted_class: Optional[int] = None
    inference_ms: Optional[float] = None
    missing_features: List[str] = Field(default_factory=list)


class FraudFirewallResponse(BaseModel):
    """Structured deterministic firewall + ONNX ML assessment."""

    transaction_id: str
    risk_score: float = Field(ge=0.0, le=1.0)
    risk_level: FirewallRiskLevel
    firewall_decision: FirewallDecision
    triggered_rules: List[str] = Field(default_factory=list)
    risk_indicators: List[str] = Field(default_factory=list)
    explanations: List[str] = Field(default_factory=list)
    ml_prediction: MlInferenceSummary = Field(default_factory=MlInferenceSummary)
    explanation_status: str = "SKIPPED"
    parsed_upi: UpiParseResponse
    vpa_validation: Optional[VpaValidationResult] = None
    brand_analysis: Optional[BrandDetectionResult] = None
    reputation: Optional[VpaReputationLookupResponse] = None
    transaction_intelligence: Optional[MuleRiskResult] = None
    gemini_intelligence: Optional[GeminiVpaIntelligenceResponse] = None
    latency_ms: float
    analyzed_at: datetime
