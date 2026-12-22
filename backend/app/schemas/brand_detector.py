"""Pydantic schemas for Brand Impersonation and Similarity Detection (Phase 2C)."""

from typing import List, Optional

from pydantic import BaseModel, Field


class BrandAnalyzeRequest(BaseModel):
    """Input payload for standalone brand similarity analysis."""

    vpa: str = Field(..., max_length=512)


class BrandDetectionResult(BaseModel):
    """Structured brand impersonation and similarity detection result."""

    input_vpa: str
    normalized_identifier: str
    matched_brand: Optional[str] = None
    matched_brand_id: Optional[str] = None
    similarity_score: float = 0.0
    matching_method: Optional[str] = None
    brand_category: Optional[str] = None
    merchant_identity_verified: bool = False
    suspicious_tokens: List[str] = Field(default_factory=list)
    unicode_indicators: List[str] = Field(default_factory=list)
    risk_indicators: List[str] = Field(default_factory=list)
    explanations: List[str] = Field(default_factory=list)
    status: str
