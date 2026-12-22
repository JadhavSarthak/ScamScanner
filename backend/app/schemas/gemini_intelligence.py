"""Pydantic schemas for Gemini AI secondary VPA intelligence and investigation."""

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class GeminiAnalysisStatus(str, Enum):
    COMPLETED = "COMPLETED"
    SKIPPED_KNOWN_VPA = "SKIPPED_KNOWN_VPA"
    DISABLED = "DISABLED"
    UNAVAILABLE = "UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    RATE_LIMITED = "RATE_LIMITED"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    INVALID_OUTPUT = "INVALID_OUTPUT"
    INVALID_VPA = "INVALID_VPA"
    ERROR = "ERROR"


class GeminiRiskAssessment(str, Enum):
    UNKNOWN = "UNKNOWN"
    LOW_RISK = "LOW_RISK"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_RISK = "HIGH_RISK"


class GeminiConfidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class GeminiVpaAnalyzeRequest(BaseModel):
    """Input payload for POST /api/v1/gemini/analyze-vpa."""

    vpa: str = Field(..., min_length=3, max_length=255)
    context: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Optional non-sensitive transaction or URI context for investigation.",
    )

    @field_validator("vpa")
    @classmethod
    def strip_vpa(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("VPA must not be empty.")
        return cleaned


class GeminiModelRawOutput(BaseModel):
    """Strict schema for validating raw JSON returned by the Gemini model."""

    risk_assessment: GeminiRiskAssessment
    risk_score: float = Field(ge=0.0, le=1.0)
    brand_impersonation: bool = False
    suspicious_patterns: List[str] = Field(default_factory=list, max_length=20)
    explanation: str = Field(..., min_length=1, max_length=1500)
    confidence: GeminiConfidence = GeminiConfidence.LOW
    limitations: List[str] = Field(default_factory=list, max_length=20)


class GeminiVpaIntelligenceResponse(BaseModel):
    """Validated structured response returned by the Gemini VPA Intelligence Engine."""

    vpa: str
    analysis_status: GeminiAnalysisStatus
    risk_assessment: GeminiRiskAssessment = GeminiRiskAssessment.UNKNOWN
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    brand_impersonation: bool = False
    suspicious_patterns: List[str] = Field(default_factory=list)
    explanation: str = ""
    confidence: GeminiConfidence = GeminiConfidence.LOW
    ownership_verified: bool = False
    account_exists_verified: bool = False
    source: str = "GEMINI_AI"
    limitations: List[str] = Field(default_factory=list)
    cache_hit: bool = False
    latency_ms: float = 0.0
    database_lookup_summary: Optional[Dict[str, Any]] = None

    @field_validator("ownership_verified", "account_exists_verified")
    @classmethod
    def enforce_unverified_by_gemini(cls, _value: bool) -> bool:
        """Gemini cannot independently verify VPA ownership or account existence."""
        return False
