"""Crowdsourced Scam Forum and VPA Reputation endpoints with rate limiting & duplicate-vote protection."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import verify_api_key
from app.database.connection import get_db
from app.schemas.forum import (
    ReputationResponse,
    ScamReportCreate,
    ScamReportResponse,
    VoteRequest,
    VoteResponse,
)
from app.services.infrastructure.redis_service import get_redis_service
from app.services.intelligence.reputation_service import (
    cast_vote,
    create_scam_report,
    get_scam_report_by_id,
    get_vpa_reputation,
    list_scam_reports,
)

router = APIRouter(prefix="/forum", tags=["Crowdsourced Forum"])


def _enforce_forum_rate_limit(
    request: Request,
    x_voter_id: Optional[str] = Header(default=None),
) -> None:
    settings = get_settings()
    client_host = request.client.host if request.client else "unknown"
    bucket = f"forum:{x_voter_id or client_host}"
    allowed = get_redis_service().check_rate_limit(
        bucket=bucket,
        limit=settings.FORUM_RATE_LIMIT_PER_MIN,
        window_sec=60,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Forum rate limit exceeded. Please try again shortly.",
        )


@router.post(
    "/reports",
    response_model=ScamReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a community scam report",
    dependencies=[Depends(verify_api_key), Depends(_enforce_forum_rate_limit)],
)
def submit_scam_report(
    payload: ScamReportCreate,
    db: Session = Depends(get_db),
) -> ScamReportResponse:
    """Create a pending scam report (never auto-blacklists on unverified submission)."""
    report = create_scam_report(db, payload, get_redis_service())
    return ScamReportResponse.model_validate(report)


@router.get(
    "/reports",
    response_model=List[ScamReportResponse],
    summary="List community scam reports",
)
def get_scam_reports(
    vpa: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> List[ScamReportResponse]:
    """Return recent community scam reports filtered by VPA or category."""
    reports = list_scam_reports(db, vpa=vpa, category=category, limit=limit)
    return [ScamReportResponse.model_validate(item) for item in reports]


@router.get(
    "/reports/{report_id}",
    response_model=ScamReportResponse,
    summary="Get a single community scam report by ID",
)
def get_scam_report(
    report_id: int,
    db: Session = Depends(get_db),
) -> ScamReportResponse:
    """Retrieve details for a specific scam report."""
    report = get_scam_report_by_id(db, report_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scam report {report_id} not found.",
        )
    return ScamReportResponse.model_validate(report)


@router.post(
    "/reports/{report_id}/vote",
    response_model=VoteResponse,
    summary="Vote to verify a scam report (duplicate votes prevented)",
    dependencies=[Depends(verify_api_key), Depends(_enforce_forum_rate_limit)],
)
def vote_on_report(
    report_id: int,
    request: Request,
    payload: Optional[VoteRequest] = None,
    x_voter_id: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> VoteResponse:
    """Cast a unique community vote; syncs VPA to Redis blacklist upon threshold."""
    client_host = request.client.host if request.client else "anonymous"
    voter_id = (payload.voter_id if payload and payload.voter_id else None) or x_voter_id or client_host
    outcome, result = cast_vote(db, report_id, voter_id, get_redis_service())
    if outcome == "not_found":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scam report {report_id} not found.",
        )
    if outcome == "duplicate" or result is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate vote: this voter has already voted on this report.",
        )
    return result


@router.get(
    "/reputation/{vpa}",
    response_model=ReputationResponse,
    summary="Get real-time reputation for a VPA",
)
def vpa_reputation(
    vpa: str,
    db: Session = Depends(get_db),
) -> ReputationResponse:
    """Check Redis blacklist/freeze status and database reports for a VPA."""
    return get_vpa_reputation(db, vpa, get_redis_service())
