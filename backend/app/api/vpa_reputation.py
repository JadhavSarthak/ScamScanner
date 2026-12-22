"""API endpoints for Phase 2D: Redis VPA Reputation & Intelligence Engine."""

import hmac
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.connection import get_db
from app.schemas.vpa_reputation import (
    VpaReputationLookupResponse,
    VpaReputationReportRequest,
    VpaReputationReportResponse,
)
from app.services.infrastructure.redis_service import get_redis_service
from app.services.intelligence.vpa_reputation_engine import (
    lookup_vpa_reputation,
    submit_vpa_reputation_report,
)

router = APIRouter(prefix="/vpa-reputation", tags=["VPA Reputation & Intelligence"])


@router.get(
    "/{vpa}",
    response_model=VpaReputationLookupResponse,
    summary="Lookup VPA reputation via Redis cache and Supabase intelligence",
)
def get_vpa_reputation_endpoint(
    vpa: str,
    db: Session = Depends(get_db),
) -> VpaReputationLookupResponse:
    """Return VPA classification, verification separation, and report counts."""
    response, is_valid = lookup_vpa_reputation(db, vpa, get_redis_service())
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid UPI VPA format.",
        )
    return response


@router.post(
    "/report",
    response_model=VpaReputationReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a VPA reputation report (rate-limited, duplicate-protected)",
)
def report_vpa_reputation_endpoint(
    payload: VpaReputationReportRequest,
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> VpaReputationReportResponse:
    """Record a community report; only authenticated API-key callers may confirm threats."""
    settings = get_settings()
    is_authorized = bool(
        settings.API_KEY
        and x_api_key
        and hmac.compare_digest(x_api_key, settings.API_KEY)
    )
    client_host = request.client.host if request.client else "anonymous"
    reporter_key = payload.reporter_id or client_host

    outcome, result = submit_vpa_reputation_report(
        db=db,
        payload=payload,
        reporter_key=reporter_key,
        is_authorized_confirmer=is_authorized,
        redis_service=get_redis_service(),
    )

    if outcome == "unauthorized_confirm":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authenticated callers may directly confirm a global blacklist entry.",
        )
    if outcome == "rate_limited":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for VPA reputation reports.",
        )
    if outcome == "duplicate":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate report: this reporter has already reported this VPA.",
        )
    return result  # type: ignore[return-value]
