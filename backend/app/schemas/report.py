"""Schemas for supporting 1930 incident dossier generation."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Report1930Create(BaseModel):
    """Payload to generate a supporting 1930 incident dossier PDF."""

    incident_description: str = Field(..., min_length=5, max_length=2000)
    amount: float = Field(..., gt=0.0)
    receiver_vpa: str = Field(..., min_length=3, max_length=255)
    utr: str = Field(..., min_length=6, max_length=32)
    incident_timestamp: str = Field(..., min_length=4, max_length=64)
    evidence_references: List[str] = Field(default_factory=list)
    risk_indicators: List[str] = Field(default_factory=list)
    tx_id: Optional[str] = Field(default=None, max_length=64)
    scam_category: str = Field(default="Suspected UPI Fraud", max_length=64)
    victim_name: Optional[str] = Field(default=None, max_length=255)
    victim_phone: Optional[str] = Field(default=None, max_length=32)
    victim_email: Optional[str] = Field(default=None, max_length=255)
    bank_name: Optional[str] = Field(default=None, max_length=128)


class Report1930Response(BaseModel):
    """Metadata and download link for a generated supporting 1930 dossier."""

    id: int
    dossier_number: str
    incident_description: str
    utr: str
    receiver_vpa: str
    amount: float
    incident_timestamp: str
    scam_category: str
    risk_score: Optional[float] = None
    risk_indicators: List[str] = Field(default_factory=list)
    evidence_references: List[str] = Field(default_factory=list)
    shap_summary: List[Dict[str, Any]] = Field(default_factory=list)
    pdf_filename: str
    download_url: str
    disclaimer: str = (
        "Supporting incident documentation only; not an official I4C or bank-issued complaint."
    )
    created_at: datetime

    model_config = {"from_attributes": True}
