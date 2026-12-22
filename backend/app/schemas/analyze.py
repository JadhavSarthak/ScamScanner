"""Schemas for real-time UPI transaction risk analysis."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, model_validator


class RiskTier(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class AnalyzeRequest(BaseModel):
    """Input payload from Mobile App, Chrome Extension, or Web Portal."""

    transaction_id: Optional[str] = Field(
        default=None,
        max_length=64,
        description="Client-supplied transaction ID (auto-generated if omitted).",
    )
    upi_uri: Optional[str] = Field(
        default=None,
        description="Raw upi:// URI scanned from QR or intercepted from intent/DOM.",
    )
    vpa: Optional[str] = Field(
        default=None,
        description="Payee VPA (e.g., merchant@okaxis). Extracted from upi_uri if omitted.",
    )
    sender_vpa: Optional[str] = Field(
        default=None,
        description="Optional sender VPA for velocity / mule-hopping graph tracking.",
    )
    amount: Optional[float] = Field(
        default=None,
        ge=0.0,
        description="Transaction amount in INR.",
    )
    intent_source: str = Field(
        default="unknown",
        description="Originating context (e.g., com.whatsapp, sms, chrome_dom, camera_qr).",
    )
    qr_hash: Optional[str] = Field(default=None, description="Optional SHA-256 of QR payload.")
    is_new_vpa: bool = Field(default=True, description="True if user has never paid this VPA.")
    sim_changed_24h: bool = Field(default=False, description="SIM swap detected in last 24h.")
    is_new_device: bool = Field(default=False, description="Unrecognized or newly bound device.")
    is_odd_hour: Optional[bool] = Field(
        default=None,
        description="Override for odd-hour (00:00-05:00 IST) demo testing.",
    )

    @model_validator(mode="after")
    def validate_vpa_or_uri(self) -> "AnalyzeRequest":
        if not self.upi_uri and not self.vpa:
            raise ValueError("Either 'upi_uri' or 'vpa' must be provided.")
        return self


class FirewallResult(BaseModel):
    """Deterministic firewall inspection output."""

    parsed_vpa: str
    intent_type: str
    original_pn: Optional[str] = None
    sanitized_pn: Optional[str] = None
    pn_stripped: bool = False
    deceptive_pn: bool = False
    currency: Optional[str] = None
    transaction_ref: Optional[str] = None
    mcc: Optional[str] = None
    merchant_verification_status: str = "unknown"
    homoglyph_detected: bool = False
    matched_brand: Optional[str] = None
    brand_similarity: float = 0.0
    reputation_status: str = "unknown"
    blocked_by_firewall: bool = False
    flags: List[str] = Field(default_factory=list)


class VelocityMetrics(BaseModel):
    """Real-time Redis sliding-window and mule-hopping metrics."""

    txns_last_60s: int = 0
    unique_receivers_60s: int = 0
    passthrough_delta_sec: Optional[float] = None
    is_mule_hopper: bool = False
    is_frozen: bool = False
    redis_available: bool = True


class MLPredictionSummary(BaseModel):
    """Structured ML inference output."""

    fraud_probability: Optional[float] = None
    predicted_class: Optional[int] = None
    latency_ms: Optional[float] = None
    model_available: bool = False


class InterventionDetail(BaseModel):
    """Recommended client-side pre-payment intervention."""

    type: str
    cooling_seconds: int = 0


class AnalyzeResponse(BaseModel):
    """Standardized risk verdict returned synchronously to the client."""

    transaction_id: str
    risk_score: float = Field(ge=0.0, le=1.0)
    risk_level: RiskTier
    decision: str
    reasons: List[str] = Field(default_factory=list)
    ml_prediction: MLPredictionSummary
    intervention: InterventionDetail
    explanation_status: str = "PENDING"
    is_blacklisted: bool = False
    rule_indicators: List[str] = Field(default_factory=list)
    score_breakdown: Dict[str, Any] = Field(default_factory=dict)
    firewall: FirewallResult
    velocity: VelocityMetrics
    latency_ms: float
    analyzed_at: datetime


class SimulateMuleRequest(BaseModel):
    """Request payload for simulating a multi-hop mule attack in Redis."""

    source_vpa: str = Field(..., min_length=3)
    target_vpas: List[str] = Field(..., min_length=2)
    amount: float = Field(default=48500.0, gt=0.0)


class SimulateMuleResponse(BaseModel):
    """Result of mule-hopping simulation."""

    source_vpa: str
    hops_recorded: int
    velocity: VelocityMetrics
    downstream_frozen_vpas: List[str]
    graph_edges: List[Dict[str, Any]]
