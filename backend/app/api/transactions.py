"""API endpoints for Phase 3: Transaction Velocity and Money-Mule Detection."""

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.security import verify_api_key
from app.schemas.transaction_velocity import (
    MuleRiskResult,
    TransactionEventRequest,
    TransactionRecordResponse,
    VelocityFeatures,
)
from app.services.velocity.mule_detection import assess_mule_risk
from app.services.velocity.transaction_velocity import get_transaction_velocity_service
from app.services.vpa.vpa_validator import validate_vpa_security

router = APIRouter(prefix="/transactions", tags=["Transaction Velocity & Mule Detection"])


@router.post(
    "/record",
    response_model=TransactionRecordResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record a transaction event for velocity tracking",
    dependencies=[Depends(verify_api_key)],
)
async def record_transaction_event(
    payload: TransactionEventRequest,
) -> TransactionRecordResponse:
    """Record an INBOUND or OUTBOUND transaction event atomically in Redis."""
    return get_transaction_velocity_service().record_transaction(payload)


@router.get(
    "/velocity/{vpa}",
    response_model=VelocityFeatures,
    summary="Get sliding-window velocity features for a VPA",
    dependencies=[Depends(verify_api_key)],
)
async def get_vpa_velocity(vpa: str) -> VelocityFeatures:
    """Return 60s and 5m behavioral velocity features without exposing counterparty PII."""
    check = validate_vpa_security(vpa)
    if not check.syntactically_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid UPI VPA format.",
        )
    return get_transaction_velocity_service().get_velocity_features(
        check.normalized_comparison_vpa
    )


@router.get(
    "/mule-risk/{vpa}",
    response_model=MuleRiskResult,
    summary="Assess behavioral money-mule risk for a VPA",
    dependencies=[Depends(verify_api_key)],
)
async def get_vpa_mule_risk(vpa: str) -> MuleRiskResult:
    """Return explainable behavioral mule-risk indicators for a VPA."""
    check = validate_vpa_security(vpa)
    if not check.syntactically_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid UPI VPA format.",
        )
    return assess_mule_risk(check.normalized_comparison_vpa)
