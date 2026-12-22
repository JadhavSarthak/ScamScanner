"""Integrated Deterministic Fraud Firewall API endpoint (Phase 2E)."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import verify_api_key
from app.database.connection import get_db
from app.schemas.fraud_firewall import FraudFirewallRequest, FraudFirewallResponse
from app.services.fraud.fraud_firewall import evaluate_fraud_firewall
from app.services.infrastructure.redis_service import get_redis_service

router = APIRouter(prefix="/analyze", tags=["Integrated Fraud Firewall"])


@router.post(
    "",
    response_model=FraudFirewallResponse,
    summary="Analyze a UPI URI using the Integrated Deterministic Fraud Firewall",
    dependencies=[Depends(verify_api_key)],
)
async def analyze_upi_firewall(
    payload: FraudFirewallRequest,
    db: Session = Depends(get_db),
) -> FraudFirewallResponse:
    """Run UPI URI parsing, VPA & Unicode validation, brand detection, and Redis/Supabase reputation checks."""
    return evaluate_fraud_firewall(
        request=payload,
        db=db,
        redis_service=get_redis_service(),
    )
