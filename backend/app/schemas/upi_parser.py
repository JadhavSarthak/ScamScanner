"""Pydantic schemas for the dedicated UPI URI Parser endpoint."""

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field

from app.schemas.brand_detector import BrandDetectionResult
from app.schemas.vpa_validator import VpaValidationResult


class UpiIntentType(str, Enum):
    PAY = "PAY"
    COLLECT = "COLLECT"
    MANDATE = "MANDATE"
    UNKNOWN = "UNKNOWN"


class UpiParseRequest(BaseModel):
    """Input payload containing a raw UPI URI."""

    upi_uri: str = Field(..., min_length=1, max_length=4096)


class ParsedUpiFields(BaseModel):
    """Extracted and normalized UPI query parameters."""

    pa: Optional[str] = None
    raw_pa: Optional[str] = None
    pn: Optional[str] = None
    am: Optional[float] = None
    cu: Optional[str] = None
    tr: Optional[str] = None
    tn: Optional[str] = None
    mc: Optional[str] = None


class UpiParseResponse(BaseModel):
    """Structured UPI URI parsing result with validation warnings."""

    is_valid: bool
    intent_type: UpiIntentType
    fields: ParsedUpiFields
    vpa_syntactically_valid: bool
    ownership_verified: bool = False
    pn_trusted: bool = False
    signature_verified: bool = False
    classification_status: str = "unknown"
    duplicate_parameters: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    vpa_validation: Optional[VpaValidationResult] = None
    brand_analysis: Optional[BrandDetectionResult] = None
    original_uri: str
