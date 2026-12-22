"""API endpoints for Phase 7: Crowdsourced Scam Reporting & Threat Intelligence."""

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.security import verify_moderator_key
from app.database.connection import get_db
from app.schemas.threat_intelligence import (
    ModerationRequest,
    ModerationResponse,
    ThreatLookupResponse,
    ThreatReportCreate,
    ThreatReportResponse,
    ThreatVoteRequest,
    ThreatVoteResponse,
)
from app.services.infrastructure.redis_service import get_redis_service
from app.services.intelligence.threat_intelligence_service import (
    list_pending_moderation_reports,
    lookup_threat_intelligence,
    moderate_threat_report,
    submit_threat_report,
    vote_threat_report,
)

router = APIRouter(prefix="/threat-intelligence", tags=["Crowdsourced Threat Intelligence"])


@router.post(
    "/reports",
    response_model=ThreatReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a crowdsourced scam report",
)
def submit_report_endpoint(
    payload: ThreatReportCreate,
    request: Request,
    db: Session = Depends(get_db),
) -> ThreatReportResponse:
    """Validate VPA/category, rate-limit, prevent duplicates, and store pending report."""
    client_host = request.client.host if request.client else "anonymous"
    reporter_key = payload.reporter_id or client_host
    outcome, result = submit_threat_report(
        db=db,
        payload=payload,
        reporter_key=reporter_key,
        redis_service=get_redis_service(),
    )
    if outcome == "invalid_vpa":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid UPI VPA format.",
        )
    if outcome == "rate_limited":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for scam report submissions.",
        )
    if outcome == "duplicate":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate report: this reporter already reported this VPA.",
        )
    return result  # type: ignore[return-value]


@router.post(
    "/reports/{report_id}/vote",
    response_model=ThreatVoteResponse,
    summary="Vote on a crowdsourced scam report",
)
def vote_report_endpoint(
    report_id: int,
    payload: ThreatVoteRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> ThreatVoteResponse:
    """Record SUSPICIOUS or LEGITIMATE vote; prevents self-voting and duplicate votes."""
    client_host = request.client.host if request.client else "anonymous"
    voter_id = payload.voter_id or client_host
    outcome, result = vote_threat_report(
        db=db,
        report_id=report_id,
        payload=payload,
        voter_id=voter_id,
        redis_service=get_redis_service(),
    )
    if outcome == "rate_limited":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for voting.",
        )
    if outcome == "not_found":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scam report {report_id} not found.",
        )
    if outcome == "self_vote":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-voting is not permitted.",
        )
    if outcome == "duplicate":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate vote: voter already voted on this report.",
        )
    return result  # type: ignore[return-value]


@router.get(
    "/moderation/pending",
    response_model=List[ThreatReportResponse],
    summary="List scam reports pending moderator review",
    dependencies=[Depends(verify_moderator_key)],
)
def get_pending_moderation_endpoint(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> List[ThreatReportResponse]:
    """Moderator-only endpoint listing PENDING and NEEDS_REVIEW reports."""
    return list_pending_moderation_reports(db, get_redis_service(), limit=limit)


@router.post(
    "/moderation/{report_id}",
    response_model=ModerationResponse,
    summary="Moderate a crowdsourced scam report (APPROVE / REJECT / NEEDS_REVIEW)",
    dependencies=[Depends(verify_moderator_key)],
)
def moderate_report_endpoint(
    report_id: int,
    payload: ModerationRequest,
    db: Session = Depends(get_db),
) -> ModerationResponse:
    """Moderator-only endpoint; APPROVE syncs confirmed threat to Redis blacklist."""
    result = moderate_threat_report(db, report_id, payload, get_redis_service())
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scam report {report_id} not found.",
        )
    return result


@router.get(
    "/lookup/{vpa}",
    response_model=ThreatLookupResponse,
    summary="Lookup crowdsourced threat intelligence for a VPA",
)
def lookup_threat_endpoint(
    vpa: str,
    db: Session = Depends(get_db),
) -> ThreatLookupResponse:
    """Return confirmed threat status and report count for a VPA."""
    result, is_valid = lookup_threat_intelligence(db, vpa, get_redis_service())
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid UPI VPA format.",
        )
    return result


@router.get(
    "/feed",
    summary="Get latest moderator-approved threat intelligence feed",
)
def get_threat_feed_endpoint(
    limit: int = Query(default=20, ge=1, le=50),
) -> Dict[str, Any]:
    """Return sanitized latest approved threats from Redis threat:feed:latest."""
    items = get_redis_service().get_threat_feed_latest(limit=limit)
    return {"items": items, "count": len(items)}
