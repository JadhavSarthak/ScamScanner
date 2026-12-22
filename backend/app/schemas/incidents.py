"""Pydantic schemas for Phase 8: 1930 Cybercrime Reporting & Bank Nodal Dossiers."""

import re
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

_UTR_12_RE = re.compile(r"^\d{12}$")


class IncidentStatus(str, Enum):
    SUBMITTED = "SUBMITTED"
    UNDER_REVIEW = "UNDER_REVIEW"
    DOSSIER_GENERATED = "DOSSIER_GENERATED"
    REPORTED_TO_1930 = "REPORTED_TO_1930"
    BANK_CONTACTED = "BANK_CONTACTED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class DossierType(str, Enum):
    CYBERCRIME_1930_DOSSIER = "CYBERCRIME_1930_DOSSIER"
    BANK_NODAL_LETTER = "BANK_NODAL_LETTER"


class EvidenceType(str, Enum):
    BANK_DEBIT_SMS = "BANK_DEBIT_SMS"
    TRANSACTION_SCREENSHOT = "TRANSACTION_SCREENSHOT"
    UPI_PAYMENT_INFO = "UPI_PAYMENT_INFO"
    SUSPICIOUS_VPA_INFO = "SUSPICIOUS_VPA_INFO"
    THREAT_INTELLIGENCE_RECORD = "THREAT_INTELLIGENCE_RECORD"


class IncidentCreate(BaseModel):
    """Validated payload to register a cybercrime incident."""

    victim_name: str = Field(..., min_length=2, max_length=255)
    victim_contact: str = Field(..., min_length=6, max_length=64)
    amount: float = Field(..., gt=0.0)
    sender_vpa: Optional[str] = Field(default=None, max_length=255)
    receiver_vpa: str = Field(..., min_length=5, max_length=255)
    transaction_id: Optional[str] = Field(default=None, max_length=64)
    utr: str = Field(..., min_length=12, max_length=12)
    transaction_timestamp: str = Field(..., min_length=4, max_length=64)
    bank_name: str = Field(..., min_length=2, max_length=128)
    scam_category: str = Field(..., min_length=2, max_length=64)
    incident_description: str = Field(..., min_length=10, max_length=2000)
    evidence_references: List[str] = Field(default_factory=list)

    @field_validator("utr")
    @classmethod
    def validate_12_digit_utr(cls, value: str) -> str:
        cleaned = value.strip()
        if not _UTR_12_RE.match(cleaned):
            raise ValueError("UTR / RRN must be an exact 12-digit numeric reference.")
        return cleaned


class IncidentStatusUpdate(BaseModel):
    """Request payload to transition incident status."""

    status: IncidentStatus
    notes: Optional[str] = Field(default=None, max_length=1000)


class IncidentStatusHistoryItem(BaseModel):
    previous_status: str
    new_status: str
    changed_by: str
    notes: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class IncidentResponse(BaseModel):
    """Serialized cybercrime incident record."""

    incident_id: str
    owner_id: str
    victim_name: str
    victim_contact: str
    amount: float
    sender_vpa: Optional[str] = None
    receiver_vpa: str
    transaction_id: Optional[str] = None
    utr: str
    transaction_timestamp: str
    bank_name: str
    scam_category: str
    incident_description: str
    evidence_references: List[str] = Field(default_factory=list)
    threat_intel_snapshot: Dict[str, Any] = Field(default_factory=dict)
    status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class PaginatedIncidentsResponse(BaseModel):
    items: List[IncidentResponse]
    total: int
    page: int
    page_size: int


class EvidenceUploadResponse(BaseModel):
    id: int
    incident_id: str
    evidence_type: EvidenceType
    object_key: str
    content_type: str
    size_bytes: int
    sha256_digest: str
    created_at: datetime


class DossierGenerateRequest(BaseModel):
    document_type: DossierType = DossierType.CYBERCRIME_1930_DOSSIER
    force_regenerate: bool = False


class DossierMetadataResponse(BaseModel):
    dossier_id: str
    incident_id: str
    document_type: DossierType
    filename: str
    download_url: str
    sha256_digest: str
    disclaimer: str = (
        "Victim-prepared supporting document only; not an official government-issued "
        "document or confirmed bank lien order."
    )
    created_at: datetime
