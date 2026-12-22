"""API router for dedicated UPI URI parsing, VPA validation, and Brand analysis."""

from fastapi import APIRouter

from app.schemas.brand_detector import BrandAnalyzeRequest, BrandDetectionResult
from app.schemas.upi_parser import UpiParseRequest, UpiParseResponse
from app.schemas.vpa_validator import VpaValidateRequest, VpaValidationResult
from app.services.vpa.brand_detector import detect_brand_impersonation
from app.services.vpa.upi_parser import parse_upi_uri_strict
from app.services.vpa.vpa_validator import validate_vpa_security

router = APIRouter(tags=["UPI URI Parser, VPA Validator & Brand Detector"])


@router.post(
    "/parse-upi",
    response_model=UpiParseResponse,
    summary="Parse and validate a UPI payment URI",
)
async def parse_upi_endpoint(payload: UpiParseRequest) -> UpiParseResponse:
    """Parse a UPI URI and return extracted fields with validation warnings."""
    return parse_upi_uri_strict(payload.upi_uri)


@router.post(
    "/validate-vpa",
    response_model=VpaValidationResult,
    summary="Validate a UPI VPA and run Unicode security checks",
)
async def validate_vpa_endpoint(payload: VpaValidateRequest) -> VpaValidationResult:
    """Validate VPA syntax and inspect Unicode lookalikes, zero-width chars, and mixed scripts."""
    return validate_vpa_security(payload.vpa)


@router.post(
    "/analyze-brand",
    response_model=BrandDetectionResult,
    summary="Detect brand impersonation and similarity in a VPA",
)
async def analyze_brand_endpoint(payload: BrandAnalyzeRequest) -> BrandDetectionResult:
    """Compare a VPA against the configurable brand dataset with false-positive protection."""
    return detect_brand_impersonation(payload.vpa)
