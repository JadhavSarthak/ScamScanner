"""Crowdsourced scam reputation service bridging PostgreSQL/SQLAlchemy and Redis."""

from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.database.models import (
    BlacklistAuditLog,
    ScamReport,
    ScamReportVote,
    ShapExplanation,
    TransactionRecord,
)
from app.schemas.forum import (
    CategoryStat,
    IntelligenceCheckResponse,
    IntelligenceStatsResponse,
    ReputationResponse,
    ScamReportCreate,
    VoteResponse,
)
from app.services.fraud.firewall import run_firewall
from app.services.infrastructure.redis_service import RedisIntelligenceService

logger = get_logger(__name__)


def create_scam_report(
    db: Session,
    payload: ScamReportCreate,
    redis_service: RedisIntelligenceService,
) -> ScamReport:
    """Persist a community scam report.

    Never automatically blacklists a VPA solely from an unverified user report;
    sets a temporary warning indicator until community verification threshold is met.
    """
    vpa_norm = payload.vpa.strip().lower()
    report = ScamReport(
        vpa=vpa_norm,
        qr_hash=payload.qr_hash,
        category=sanitize_text(payload.category, 64),
        description=sanitize_text(payload.description, 2000),
        reporter_handle=sanitize_text(payload.reporter_handle, 128),
        utr=sanitize_text(payload.utr, 32) if payload.utr else None,
        amount=payload.amount,
        upvotes=1,
        verified=False,
        status="pending",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    # Record initial reporter vote to prevent self-duplicate voting
    initial_voter = sanitize_text(payload.reporter_handle, 128) or "anonymous"
    if initial_voter != "anonymous":
        db.add(ScamReportVote(report_id=report.id, voter_id=initial_voter))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()

    redis_service.set_temporary_reputation(
        vpa_norm,
        status="temporary_warning",
        reason=f"pending_report:{report.category}",
        ttl_sec=3600,
    )
    return report


def list_scam_reports(
    db: Session,
    vpa: Optional[str] = None,
    category: Optional[str] = None,
    limit: int = 50,
) -> List[ScamReport]:
    """Query recent community scam reports."""
    query = db.query(ScamReport)
    if vpa:
        query = query.filter(ScamReport.vpa == vpa.strip().lower())
    if category:
        query = query.filter(ScamReport.category == category.strip())
    return query.order_by(ScamReport.created_at.desc()).limit(limit).all()


def get_scam_report_by_id(db: Session, report_id: int) -> Optional[ScamReport]:
    """Fetch a single scam report by primary key."""
    return db.query(ScamReport).filter(ScamReport.id == report_id).first()


def cast_vote(
    db: Session,
    report_id: int,
    voter_id: str,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[VoteResponse]]:
    """Record a unique community vote and blacklist VPA once threshold is reached.

    Returns (status_code, VoteResponse|None) where status_code is one of:
    'ok', 'not_found', 'duplicate'.
    """
    settings = get_settings()
    report = db.query(ScamReport).filter(ScamReport.id == report_id).first()
    if report is None:
        return "not_found", None

    clean_voter = sanitize_text(voter_id, 128)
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

    db.add(ScamReportVote(report_id=report_id, voter_id=clean_voter))
    report.upvotes += 1

    blacklisted = False
    if report.upvotes >= settings.FORUM_AUTO_BLACKLIST_VOTES:
        report.verified = True
        report.status = "verified"
        reason = f"community_verified:{report.category}"
        redis_service.blacklist_vpa(report.vpa, reason=reason)
        db.add(
            BlacklistAuditLog(
                vpa=report.vpa,
                action="BLACKLIST",
                reason=reason,
                triggered_by=f"community_votes:{clean_voter}",
            )
        )
        logger.info("Audit: VPA %s blacklisted via community verification", report.vpa)
        blacklisted = True

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return "duplicate", None

    db.refresh(report)
    return "ok", VoteResponse(
        report_id=report.id,
        vpa=report.vpa,
        upvotes=report.upvotes,
        verified=report.verified,
        blacklisted_in_redis=blacklisted or redis_service.is_vpa_blacklisted(report.vpa),
    )


def get_vpa_reputation(
    db: Session,
    vpa: str,
    redis_service: RedisIntelligenceService,
) -> ReputationResponse:
    """Aggregate Redis and database reputation for a given VPA."""
    vpa_norm = vpa.strip().lower()
    reports = db.query(ScamReport).filter(ScamReport.vpa == vpa_norm).all()
    is_blacklisted = redis_service.is_vpa_blacklisted(vpa_norm)
    is_frozen = redis_service.is_vpa_frozen(vpa_norm)
    rep_indicator = redis_service.get_reputation_indicator(vpa_norm)
    total_upvotes = sum(r.upvotes for r in reports)
    categories = sorted({r.category for r in reports})

    if is_blacklisted or is_frozen:
        risk_status = "BLOCKED"
    elif reports or (rep_indicator and rep_indicator.get("status") == "temporary_warning"):
        risk_status = "SUSPICIOUS"
    else:
        risk_status = "CLEAN"

    return ReputationResponse(
        vpa=vpa_norm,
        is_blacklisted=is_blacklisted,
        is_frozen=is_frozen,
        report_count=len(reports),
        total_upvotes=total_upvotes,
        categories=categories,
        risk_status=risk_status,
    )


def get_intelligence_check(
    db: Session,
    vpa: str,
    redis_service: RedisIntelligenceService,
) -> IntelligenceCheckResponse:
    """Return privacy-safe VPA intelligence without exposing PII."""
    vpa_norm = vpa.strip().lower()
    reports = db.query(ScamReport).filter(ScamReport.vpa == vpa_norm).all()

    is_blacklisted = redis_service.is_vpa_blacklisted(vpa_norm)
    is_frozen = redis_service.is_vpa_frozen(vpa_norm)
    rep_indicator = redis_service.get_reputation_indicator(vpa_norm)

    report_count = len(reports)
    verified_reports = [r for r in reports if r.verified]
    if is_blacklisted or verified_reports:
        verification_status = "verified"
    elif report_count > 0:
        verification_status = "pending"
    else:
        verification_status = "unreported"

    category_counts = Counter(r.category for r in reports if r.category)
    categories = [cat for cat, _ in category_counts.most_common()]
    threat_category = categories[0] if categories else None

    firewall_res, _ = run_firewall(vpa=vpa_norm, redis_service=redis_service)
    risk_indicators: List[str] = list(firewall_res.flags)
    if rep_indicator and rep_indicator.get("status") == "temporary_warning":
        if "TEMPORARY_WARNING" not in risk_indicators:
            risk_indicators.append("TEMPORARY_WARNING")
    if report_count >= 3 and "MULTIPLE_COMMUNITY_REPORTS" not in risk_indicators:
        risk_indicators.append("MULTIPLE_COMMUNITY_REPORTS")

    if is_blacklisted or is_frozen:
        reputation = "BLOCKED"
    elif report_count > 0 or (
        rep_indicator and rep_indicator.get("status") in ("temporary_warning", "suspicious")
    ):
        reputation = "SUSPICIOUS"
    else:
        reputation = "CLEAN"

    return IntelligenceCheckResponse(
        vpa=vpa_norm,
        reputation=reputation,
        report_count=report_count,
        verification_status=verification_status,
        threat_category=threat_category,
        categories=categories,
        risk_indicators=risk_indicators,
    )


def get_intelligence_stats(
    db: Session,
    redis_service: RedisIntelligenceService,
) -> IntelligenceStatsResponse:
    """Return PII-free aggregated threat intelligence metrics."""
    total_tx = db.query(func.count(TransactionRecord.id)).scalar() or 0
    high_tx = (
        db.query(func.count(TransactionRecord.id))
        .filter(TransactionRecord.risk_tier == "HIGH")
        .scalar()
        or 0
    )
    med_tx = (
        db.query(func.count(TransactionRecord.id))
        .filter(TransactionRecord.risk_tier == "MEDIUM")
        .scalar()
        or 0
    )
    low_tx = (
        db.query(func.count(TransactionRecord.id))
        .filter(TransactionRecord.risk_tier == "LOW")
        .scalar()
        or 0
    )
    total_reports = db.query(func.count(ScamReport.id)).scalar() or 0
    verified_reports = (
        db.query(func.count(ScamReport.id))
        .filter(ScamReport.verified.is_(True))
        .scalar()
        or 0
    )
    unique_vpas = db.query(func.count(func.distinct(ScamReport.vpa))).scalar() or 0

    cat_rows = (
        db.query(ScamReport.category, func.count(ScamReport.id).label("cnt"))
        .group_by(ScamReport.category)
        .order_by(func.count(ScamReport.id).desc())
        .limit(5)
        .all()
    )
    top_categories = [
        CategoryStat(category=row[0], count=int(row[1])) for row in cat_rows
    ]

    return IntelligenceStatsResponse(
        total_transactions_analyzed=int(total_tx),
        high_risk_transactions=int(high_tx),
        medium_risk_transactions=int(med_tx),
        low_risk_transactions=int(low_tx),
        total_scam_reports=int(total_reports),
        verified_scam_reports=int(verified_reports),
        unique_reported_vpas=int(unique_vpas),
        top_threat_categories=top_categories,
        recent_mule_edges_count=len(redis_service.get_recent_mule_graph()),
    )


def get_shap_record(
    db: Session,
    tx_id: str,
    redis_service: RedisIntelligenceService,
) -> Optional[Dict[str, Any]]:
    """Retrieve SHAP explanation from DB or Redis cache."""
    row = db.query(ShapExplanation).filter(ShapExplanation.tx_id == tx_id).first()
    if row is not None:
        return {
            "tx_id": row.tx_id,
            "base_value": row.base_value,
            "prediction_score": row.prediction_score,
            "model_version": row.model_version,
            "top_features": row.top_features,
            "created_at": row.created_at,
        }
    return redis_service.get_txn_shap(tx_id)


def list_recent_shap_records(db: Session, limit: int = 20) -> List[Dict[str, Any]]:
    """List recent SHAP explanation records."""
    rows = (
        db.query(ShapExplanation)
        .order_by(ShapExplanation.created_at.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "tx_id": r.tx_id,
            "base_value": r.base_value,
            "prediction_score": r.prediction_score,
            "model_version": r.model_version,
            "top_features": r.top_features,
            "created_at": r.created_at,
        }
        for r in rows
    ]
