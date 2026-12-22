"""Schemas for crowdsourced scam forum and reputation intelligence."""

import re
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator

from app.core.security import mask_utr

_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")
_MALICIOUS_TEXT_RE = re.compile(
    r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*iframe)",
    re.IGNORECASE,
)


class ScamReportCreate(BaseModel):
    """Create a new community scam report."""

    vpa: str = Field(..., min_length=5, max_length=255)
    qr_hash: Optional[str] = Field(default=None, max_length=128)
    category: str = Field(..., min_length=2, max_length=64)
    description: str = Field(..., min_length=5, max_length=2000)
    reporter_handle: str = Field(default="anonymous", max_length=128)
    utr: Optional[str] = Field(default=None, max_length=32)
    amount: Optional[float] = Field(default=None, ge=0.0)

    @field_validator("vpa")
    @classmethod
    def validate_upi_vpa(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _UPI_VPA_RE.match(cleaned):
            raise ValueError("Invalid UPI VPA format (expected handle@provider).")
        return cleaned

    @field_validator("description", "category", "reporter_handle")
    @classmethod
    def reject_malicious_markup(cls, value: str) -> str:
        if _MALICIOUS_TEXT_RE.search(value):
            raise ValueError("Potentially malicious script or markup detected.")
        return value


class ScamReportResponse(BaseModel):
    """Serialized community scam report (sensitive UTR masked)."""

    id: int
    vpa: str
    qr_hash: Optional[str] = None
    category: str
    description: str
    reporter_handle: str
    utr: Optional[str] = None
    amount: Optional[float] = None
    upvotes: int
    verified: bool
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("utr", mode="before")
    @classmethod
    def mask_public_utr(cls, value: Optional[str]) -> Optional[str]:
        return mask_utr(value)


class VoteRequest(BaseModel):
    """Optional voter identity for duplicate-vote protection."""

    voter_id: Optional[str] = Field(default=None, min_length=2, max_length=128)


class VoteResponse(BaseModel):
    """Response after voting on a scam report."""

    report_id: int
    vpa: str
    upvotes: int
    verified: bool
    blacklisted_in_redis: bool


class ReputationResponse(BaseModel):
    """Real-time VPA reputation summary."""

    vpa: str
    is_blacklisted: bool
    is_frozen: bool
    report_count: int
    total_upvotes: int
    categories: List[str] = Field(default_factory=list)
    risk_status: str


class IntelligenceCheckResponse(BaseModel):
    """Privacy-safe public VPA threat intelligence check."""

    vpa: str
    reputation: str
    report_count: int
    verification_status: str
    threat_category: Optional[str] = None
    categories: List[str] = Field(default_factory=list)
    risk_indicators: List[str] = Field(default_factory=list)


class CategoryStat(BaseModel):
    """Aggregated count for a scam category."""

    category: str
    count: int


class IntelligenceStatsResponse(BaseModel):
    """Aggregated, PII-free threat intelligence statistics."""

    total_transactions_analyzed: int
    high_risk_transactions: int
    medium_risk_transactions: int
    low_risk_transactions: int
    total_scam_reports: int
    verified_scam_reports: int
    unique_reported_vpas: int
    top_threat_categories: List[CategoryStat] = Field(default_factory=list)
    recent_mule_edges_count: int
