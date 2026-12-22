"""Pydantic schemas for Advanced VPA Validation and Unicode Security."""

from typing import List

from pydantic import BaseModel, Field


class VpaValidateRequest(BaseModel):
    """Input payload for standalone VPA validation."""

    vpa: str = Field(..., min_length=1, max_length=512)


class SuspiciousCharDetail(BaseModel):
    """Explainable detail for a suspicious or non-ASCII character."""

    index: int
    char: str
    codepoint: str
    unicode_name: str
    category: str
    script: str
    reason: str


class VpaValidationResult(BaseModel):
    """Structured VPA syntactic and Unicode security analysis."""

    original_vpa: str
    normalized_comparison_vpa: str
    syntactically_valid: bool
    ownership_verified: bool = False
    unicode_risk_indicators: List[str] = Field(default_factory=list)
    mixed_script_detected: bool = False
    detected_scripts: List[str] = Field(default_factory=list)
    suspicious_characters: List[SuspiciousCharDetail] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    validation_status: str
