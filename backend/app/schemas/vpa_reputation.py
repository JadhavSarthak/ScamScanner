"""Pydantic schemas for Phase 2D: Redis VPA Reputation and Intelligence Engine."""

import re
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")
_MALICIOUS_TEXT_RE = re.compile(
    r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*iframe)",
    re.IGNORECASE,
)


class VpaClassification(str, Enum):
    VERIFIED_SOURCE_RECORD = "VERIFIED_SOURCE_RECORD"
    REPORTED_SCAM = "REPORTED_SCAM"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"


class VpaReputationLookupResponse(BaseModel):
    """Structured VPA reputation lookup response."""

    vpa: str
    classification: VpaClassification
    source: Optional[str] = None
    source_verified: bool = False
    community_report_count: int = 0
    community_verified: bool = False
    is_blacklisted: bool = False
    community_metadata: Dict[str, Any] = Field(default_factory=dict)
    cache_hit: bool = False
    redis_available: bool = False
    supabase_available: bool = True
    warnings: List[str] = Field(default_factory=list)


class VpaReputationReportRequest(BaseModel):
    """Request payload for submitting a VPA reputation/scam report."""

    vpa: str = Field(..., min_length=5, max_length=255)
    category: str = Field(..., min_length=2, max_length=64)
    description: str = Field(..., min_length=5, max_length=2000)
    reporter_id: Optional[str] = Field(default=None, min_length=2, max_length=128)
    confirm_threat: bool = Field(
        default=False,
        description="Requires authenticated API key; unauthenticated callers cannot confirm global blacklists.",
    )

    @field_validator("vpa")
    @classmethod
    def validate_vpa_format(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _UPI_VPA_RE.match(cleaned):
            raise ValueError("Invalid UPI VPA format (expected handle@provider).")
        return cleaned

    @field_validator("category", "description")
    @classmethod
    def reject_malicious_markup(cls, value: str) -> str:
        if _MALICIOUS_TEXT_RE.search(value):
            raise ValueError("Potentially malicious script or markup detected.")
        return value


class VpaReputationReportResponse(BaseModel):
    """Response after submitting a VPA reputation report."""

    report_id: Optional[int] = None
    vpa: str
    classification: VpaClassification
    community_report_count: int
    source_verified: bool = False
    community_verified: bool = False
    blacklisted_in_redis: bool = False
    cache_invalidated: bool = True
