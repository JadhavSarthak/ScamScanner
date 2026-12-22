"""Pydantic schemas for Phase 7: Crowdsourced Scam Reporting & Threat Intelligence."""

import re
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

_MALICIOUS_TEXT_RE = re.compile(
    r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*iframe)",
    re.IGNORECASE,
)


class ScamCategory(str, Enum):
    PHISHING = "PHISHING"
    QR_SCAM = "QR_SCAM"
    DIGITAL_ARREST = "DIGITAL_ARREST"
    FAKE_KYC = "FAKE_KYC"
    FAKE_REFUND = "FAKE_REFUND"
    TASK_SCAM = "TASK_SCAM"
    IMPERSONATION = "IMPERSONATION"
    COLLECT_REQUEST = "COLLECT_REQUEST"
    MANDATE_SCAM = "MANDATE_SCAM"
    OTHER = "OTHER"


class VoteType(str, Enum):
    SUSPICIOUS = "SUSPICIOUS"
    LEGITIMATE = "LEGITIMATE"


class ModerationAction(str, Enum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class ThreatReportCreate(BaseModel):
    """Create a crowdsourced scam report."""

    vpa: str = Field(..., min_length=5, max_length=255)
    scam_category: ScamCategory
    description: str = Field(..., min_length=10, max_length=2000)
    transaction_ref: Optional[str] = Field(default=None, max_length=64)
    reporter_id: Optional[str] = Field(default=None, min_length=2, max_length=128)
    evidence_metadata: Optional[Dict[str, Any]] = Field(default=None)

    @field_validator("description")
    @classmethod
    def reject_malicious_markup(cls, value: str) -> str:
        if _MALICIOUS_TEXT_RE.search(value):
            raise ValueError("Potentially malicious script or markup detected.")
        return value


class ThreatReportResponse(BaseModel):
    """Serialized crowdsourced scam report (sensitive credentials excluded)."""

    id: int
    vpa: str
    scam_category: str
    description: str
    transaction_ref: Optional[str] = None
    reporter_id: str
    verification_status: str
    moderation_status: str
    suspicious_votes: int
    legitimate_votes: int
    blacklisted_in_redis: bool = False
    created_at: datetime


class ThreatVoteRequest(BaseModel):
    """Community verification vote payload."""

    vote_type: VoteType
    voter_id: Optional[str] = Field(default=None, min_length=2, max_length=128)


class ThreatVoteResponse(BaseModel):
    """Result after recording a community vote."""

    report_id: int
    vpa: str
    vote_type: VoteType
    suspicious_votes: int
    legitimate_votes: int
    verification_status: str
    moderation_status: str
    authoritatively_verified: bool = False
    blacklisted_in_redis: bool = False


class ModerationRequest(BaseModel):
    """Moderator decision payload."""

    action: ModerationAction
    moderator_id: str = Field(..., min_length=2, max_length=128)
    notes: Optional[str] = Field(default=None, max_length=1000)


class ModerationResponse(BaseModel):
    """Audit response after moderating a scam report."""

    report_id: int
    vpa: str
    action: ModerationAction
    previous_status: str
    new_status: str
    moderator_id: str
    synced_to_redis_blacklist: bool
    moderated_at: datetime


class ThreatLookupResponse(BaseModel):
    """Public threat intelligence lookup for a VPA."""

    vpa: str
    is_confirmed_threat: bool
    scam_category: Optional[str] = None
    report_count: int
    verification_status: str
    moderation_status: str
    redis_threat_active: bool
    warnings: List[str] = Field(default_factory=list)
