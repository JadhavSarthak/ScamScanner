"""Phase 7: Crowdsourced Scam Reporting, Community Voting, Moderation & Threat Sync Service."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.database.models import (
    BlacklistAuditLog,
    ReportModeration,
    ScamReport,
    ScamReportVote,
    ThreatIntelligenceRecord,
)
from app.schemas.threat_intelligence import (
    ModerationAction,
    ModerationRequest,
    ModerationResponse,
    ThreatLookupResponse,
    ThreatReportCreate,
    ThreatReportResponse,
    ThreatVoteRequest,
    ThreatVoteResponse,
    VoteType,
)
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.vpa.vpa_validator import validate_vpa_security

logger = get_logger(__name__)

_FORBIDDEN_EVIDENCE_KEYS = {"password", "otp", "pin", "cvv", "secret", "token"}


def _sanitize_evidence_metadata(meta: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not meta:
        return None
    cleaned: Dict[str, Any] = {}
    for k, v in meta.items():
        if str(k).lower() in _FORBIDDEN_EVIDENCE_KEYS:
            continue
        cleaned[sanitize_text(str(k), 64)] = sanitize_text(str(v), 256)
    return cleaned or None


def _to_report_response(
    report: ScamReport, redis_service: RedisIntelligenceService
) -> ThreatReportResponse:
    return ThreatReportResponse(
        id=report.id,
        vpa=report.vpa,
        scam_category=report.category,
        description=report.description,
        transaction_ref=report.transaction_ref,
        reporter_id=report.reporter_handle,
        verification_status=report.verification_status,
        moderation_status=report.moderation_status,
        suspicious_votes=report.suspicious_votes,
        legitimate_votes=report.legitimate_votes,
        blacklisted_in_redis=redis_service.is_vpa_blacklisted(report.vpa),
        created_at=report.created_at,
    )


def submit_threat_report(
    db: Session,
    payload: ThreatReportCreate,
    reporter_key: str,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[ThreatReportResponse]]:
    """Validate VPA & category, rate-limit, prevent duplicates, and store pending report.

    Never automatically blacklists a VPA from a single unverified report.
    """
    settings = get_settings()
    vpa_check = validate_vpa_security(payload.vpa)
    if not vpa_check.syntactically_valid:
        return "invalid_vpa", None

    vpa_norm = vpa_check.normalized_comparison_vpa
    clean_reporter = sanitize_text(payload.reporter_id or reporter_key, 128)

    if not redis_service.check_rate_limit(
        bucket=f"threat_report:{clean_reporter}",
        limit=settings.FORUM_RATE_LIMIT_PER_MIN,
        window_sec=60,
    ):
        return "rate_limited", None

    existing = (
        db.query(ScamReport)
        .filter(
            ScamReport.vpa == vpa_norm,
            ScamReport.reporter_handle == clean_reporter,
        )
        .first()
    )
    if existing is not None:
        return "duplicate", None

    report = ScamReport(
        vpa=vpa_norm,
        category=payload.scam_category.value,
        description=sanitize_text(payload.description, 2000),
        reporter_handle=clean_reporter,
        transaction_ref=sanitize_text(payload.transaction_ref, 64)
        if payload.transaction_ref
        else None,
        evidence_metadata=_sanitize_evidence_metadata(payload.evidence_metadata),
        upvotes=1,
        suspicious_votes=0,
        legitimate_votes=0,
        verified=False,
        status="pending",
        verification_status="unverified",
        moderation_status="PENDING",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    redis_service.record_threat_report_in_redis(vpa_norm, payload.scam_category.value)
    redis_service.set_temporary_reputation(
        vpa_norm,
        status="temporary_warning",
        reason=f"unreviewed_report:{payload.scam_category.value}",
        ttl_sec=3600,
    )

    return "ok", _to_report_response(report, redis_service)


def vote_threat_report(
    db: Session,
    report_id: int,
    payload: ThreatVoteRequest,
    voter_id: str,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[ThreatVoteResponse]]:
    """Record a community vote (SUSPICIOUS or LEGITIMATE).

    Prevents self-voting and duplicate voting. Community consensus never
    automatically marks a VPA as officially verified or blacklisted.
    """
    settings = get_settings()
    clean_voter = sanitize_text(voter_id, 128)

    if not redis_service.check_rate_limit(
        bucket=f"threat_vote:{clean_voter}",
        limit=settings.FORUM_RATE_LIMIT_PER_MIN,
        window_sec=60,
    ):
        return "rate_limited", None

    report = db.query(ScamReport).filter(ScamReport.id == report_id).first()
    if report is None:
        return "not_found", None

    if report.reporter_handle and report.reporter_handle == clean_voter:
        return "self_vote", None

    existing_vote = (
        db.query(ScamReportVote)
        .filter(
            ScamReportVote.report_id == report_id,
            ScamReportVote.voter_id == clean_voter,
        )
        .first()
    )
    if existing_vote is not None:
        return "duplicate", None

    db.add(
        ScamReportVote(
            report_id=report_id,
            voter_id=clean_voter,
            vote_type=payload.vote_type.value,
        )
    )
    if payload.vote_type == VoteType.SUSPICIOUS:
        report.suspicious_votes += 1
        report.upvotes += 1
    else:
        report.legitimate_votes += 1

    if report.suspicious_votes >= settings.FORUM_AUTO_BLACKLIST_VOTES:
        report.verification_status = "community_consensus_pending_moderation"

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return "duplicate", None

    db.refresh(report)
    return (
        "ok",
        ThreatVoteResponse(
            report_id=report.id,
            vpa=report.vpa,
            vote_type=payload.vote_type,
            suspicious_votes=report.suspicious_votes,
            legitimate_votes=report.legitimate_votes,
            verification_status=report.verification_status,
            moderation_status=report.moderation_status,
            authoritatively_verified=False,
            blacklisted_in_redis=redis_service.is_vpa_blacklisted(report.vpa),
        ),
    )


def list_pending_moderation_reports(
    db: Session,
    redis_service: RedisIntelligenceService,
    limit: int = 50,
) -> List[ThreatReportResponse]:
    """List reports awaiting moderator review."""
    rows = (
        db.query(ScamReport)
        .filter(ScamReport.moderation_status.in_(["PENDING", "NEEDS_REVIEW"]))
        .order_by(ScamReport.created_at.desc())
        .limit(limit)
        .all()
    )
    return [_to_report_response(r, redis_service) for r in rows]


def moderate_threat_report(
    db: Session,
    report_id: int,
    payload: ModerationRequest,
    redis_service: RedisIntelligenceService,
) -> Optional[ModerationResponse]:
    """Apply moderator decision (APPROVE / REJECT / NEEDS_REVIEW) with audit trail."""
    report = db.query(ScamReport).filter(ScamReport.id == report_id).first()
    if report is None:
        return None

    previous_status = report.moderation_status
    clean_mod = sanitize_text(payload.moderator_id, 128)
    clean_notes = sanitize_text(payload.notes, 1000) if payload.notes else None
    now = datetime.now(timezone.utc)
    synced_to_redis = False

    if payload.action == ModerationAction.APPROVE:
        report.moderation_status = "APPROVED"
        report.verification_status = "moderator_approved"
        report.verified = True
        report.status = "verified"

        existing_threat = (
            db.query(ThreatIntelligenceRecord)
            .filter(ThreatIntelligenceRecord.vpa == report.vpa)
            .first()
        )
        if existing_threat is None:
            db.add(
                ThreatIntelligenceRecord(
                    vpa=report.vpa,
                    scam_category=report.category,
                    source="community_moderated",
                    confidence_level="MODERATOR_APPROVED",
                    approved_report_id=report.id,
                    is_active=True,
                    approved_by=clean_mod,
                    approved_at=now,
                )
            )
        else:
            existing_threat.scam_category = report.category
            existing_threat.approved_report_id = report.id
            existing_threat.is_active = True
            existing_threat.approved_by = clean_mod
            existing_threat.approved_at = now

        db.add(
            BlacklistAuditLog(
                vpa=report.vpa,
                action="BLACKLIST",
                reason=f"moderator_approved:{report.category}",
                triggered_by=clean_mod,
            )
        )
        redis_service.sync_approved_threat_in_redis(
            vpa=report.vpa,
            category=report.category,
            report_id=report.id,
            moderator_id=clean_mod,
        )
        synced_to_redis = True

    elif payload.action == ModerationAction.REJECT:
        report.moderation_status = "REJECTED"
        report.verification_status = "rejected"
        report.verified = False
        report.status = "rejected"
        redis_service.invalidate_vpa_reputation_cache(report.vpa)
    else:
        report.moderation_status = "NEEDS_REVIEW"

    db.add(
        ReportModeration(
            report_id=report.id,
            moderator_id=clean_mod,
            action=payload.action.value,
            notes=clean_notes,
            previous_status=previous_status,
            new_status=report.moderation_status,
        )
    )
    db.commit()
    db.refresh(report)

    logger.info(
        "Moderation %s on report=%d vpa=%s by=%s",
        payload.action.value,
        report.id,
        report.vpa,
        clean_mod,
    )

    return ModerationResponse(
        report_id=report.id,
        vpa=report.vpa,
        action=payload.action,
        previous_status=previous_status,
        new_status=report.moderation_status,
        moderator_id=clean_mod,
        synced_to_redis_blacklist=synced_to_redis,
        moderated_at=now,
    )


def lookup_threat_intelligence(
    db: Session,
    vpa: str,
    redis_service: RedisIntelligenceService,
) -> Tuple[ThreatLookupResponse, bool]:
    """Lookup crowdsourced threat intelligence for a VPA."""
    vpa_check = validate_vpa_security(vpa)
    if not vpa_check.syntactically_valid:
        return (
            ThreatLookupResponse(
                vpa=vpa.strip().lower(),
                is_confirmed_threat=False,
                report_count=0,
                verification_status="invalid",
                moderation_status="NONE",
                redis_threat_active=False,
                warnings=["INVALID_VPA_FORMAT"],
            ),
            False,
        )

    vpa_norm = vpa_check.normalized_comparison_vpa
    redis_threat = redis_service.get_threat_vpa(vpa_norm)
    threat_row = (
        db.query(ThreatIntelligenceRecord)
        .filter(
            ThreatIntelligenceRecord.vpa == vpa_norm,
            ThreatIntelligenceRecord.is_active.is_(True),
        )
        .first()
    )
    reports = db.query(ScamReport).filter(ScamReport.vpa == vpa_norm).all()

    is_confirmed = bool(redis_threat is not None or threat_row is not None)
    category = (
        (redis_threat.get("scam_category") if redis_threat else None)
        or (threat_row.scam_category if threat_row else None)
        or (reports[0].category if reports else None)
    )
    verification_status = (
        "moderator_approved"
        if is_confirmed
        else (reports[0].verification_status if reports else "unreported")
    )
    moderation_status = (
        "APPROVED"
        if is_confirmed
        else (reports[0].moderation_status if reports else "NONE")
    )

    warnings: List[str] = []
    if reports and not is_confirmed:
        warnings.append("UNREVIEWED_COMMUNITY_REPORTS_ONLY")

    return (
        ThreatLookupResponse(
            vpa=vpa_norm,
            is_confirmed_threat=is_confirmed,
            scam_category=category,
            report_count=len(reports),
            verification_status=verification_status,
            moderation_status=moderation_status,
            redis_threat_active=redis_threat is not None,
            warnings=warnings,
        ),
        True,
    )
