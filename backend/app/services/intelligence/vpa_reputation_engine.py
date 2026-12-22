"""Phase 2D: Redis VPA Reputation and Intelligence Engine with Supabase integration."""

from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.database.models import (
    BlacklistAuditLog,
    ScamReport,
    VpaIntelligenceRecord,
)
from app.schemas.vpa_reputation import (
    VpaClassification,
    VpaReputationLookupResponse,
    VpaReputationReportRequest,
    VpaReputationReportResponse,
)
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.vpa.vpa_validator import validate_vpa_security

logger = get_logger(__name__)


def lookup_vpa_reputation(
    db: Session,
    vpa: str,
    redis_service: RedisIntelligenceService,
) -> Tuple[VpaReputationLookupResponse, bool]:
    """Lookup VPA reputation using Redis cache + Supabase PostgreSQL.

    Returns (response, is_syntactically_valid).
    Keeps source verification strictly separate from community reports.
    """
    vpa_check = validate_vpa_security(vpa)
    if not vpa_check.syntactically_valid:
        return (
            VpaReputationLookupResponse(
                vpa=vpa.strip().lower(),
                classification=VpaClassification.UNKNOWN,
                warnings=["INVALID_VPA_FORMAT", *vpa_check.warnings],
                redis_available=redis_service._redis_available,
            ),
            False,
        )

    vpa_norm = vpa_check.normalized_comparison_vpa
    warnings: List[str] = []
    is_blacklisted = redis_service.is_vpa_blacklisted(vpa_norm)
    redis_count, redis_meta = redis_service.get_scam_report_stats_from_redis(vpa_norm)

    # 1. Check Redis cache first (reputation:cache:{vpa})
    cached = redis_service.get_cached_vpa_intelligence(vpa_norm)
    if cached is not None:
        classification = VpaClassification(cached.get("classification", "UNKNOWN"))
        if is_blacklisted and classification != VpaClassification.VERIFIED_SOURCE_RECORD:
            classification = VpaClassification.REPORTED_SCAM
        return (
            VpaReputationLookupResponse(
                vpa=vpa_norm,
                classification=classification,
                source=cached.get("source"),
                source_verified=bool(cached.get("source_verified", False)),
                community_report_count=max(
                    int(cached.get("community_report_count", 0)), redis_count
                ),
                community_verified=bool(cached.get("community_verified", False)),
                is_blacklisted=is_blacklisted,
                community_metadata=redis_meta,
                cache_hit=True,
                redis_available=redis_service._redis_available,
                supabase_available=True,
                warnings=warnings,
            ),
            True,
        )

    # 2. Cache miss -> query Supabase PostgreSQL gracefully
    supabase_available = True
    intel_row: Optional[VpaIntelligenceRecord] = None
    db_reports: List[ScamReport] = []
    try:
        intel_row = (
            db.query(VpaIntelligenceRecord)
            .filter(VpaIntelligenceRecord.vpa == vpa_norm)
            .first()
        )
        db_reports = db.query(ScamReport).filter(ScamReport.vpa == vpa_norm).all()
    except Exception as exc:
        supabase_available = False
        warnings.append("SUPABASE_UNAVAILABLE")
        logger.warning("Supabase VPA lookup failed gracefully: %s", exc)
        try:
            db.rollback()
        except Exception:
            pass

    db_report_count = max(len(db_reports), redis_count)
    community_verified = any(r.verified for r in db_reports)

    source: Optional[str] = None
    source_verified = False
    classification = VpaClassification.UNKNOWN

    if intel_row is not None:
        source = intel_row.source
        source_verified = bool(intel_row.source_verified)
        if source_verified:
            classification = VpaClassification.VERIFIED_SOURCE_RECORD
        elif intel_row.classification in VpaClassification.__members__:
            classification = VpaClassification(intel_row.classification)

    # Community reports / blacklist never turn a VPA into VERIFIED_SOURCE_RECORD
    if not source_verified:
        if is_blacklisted or community_verified:
            classification = VpaClassification.REPORTED_SCAM
            source = source or "community_reports"
        elif db_report_count > 0 or redis_service.get_reputation_indicator(vpa_norm):
            classification = VpaClassification.SUSPICIOUS
            source = source or "community_reports"

    # Cache Supabase result in Redis if DB was reachable
    if supabase_available:
        cache_payload: Dict[str, Any] = {
            "classification": classification.value,
            "source": source,
            "source_verified": source_verified,
            "community_report_count": db_report_count,
            "community_verified": community_verified,
        }
        redis_service.cache_vpa_intelligence(
            vpa_norm,
            cache_payload,
            ttl_sec=get_settings().REDIS_REPUTATION_CACHE_TTL_SEC,
        )

    return (
        VpaReputationLookupResponse(
            vpa=vpa_norm,
            classification=classification,
            source=source,
            source_verified=source_verified,
            community_report_count=db_report_count,
            community_verified=community_verified,
            is_blacklisted=is_blacklisted,
            community_metadata=redis_meta,
            cache_hit=False,
            redis_available=redis_service._redis_available,
            supabase_available=supabase_available,
            warnings=warnings,
        ),
        True,
    )


def submit_vpa_reputation_report(
    db: Session,
    payload: VpaReputationReportRequest,
    reporter_key: str,
    is_authorized_confirmer: bool,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[VpaReputationReportResponse]]:
    """Submit a VPA reputation report with spam, duplicate, and auth guards.

    Returns (status_code, response_or_none) where status_code is:
    'ok', 'rate_limited', 'duplicate', or 'unauthorized_confirm'.
    """
    settings = get_settings()
    if payload.confirm_threat and not is_authorized_confirmer:
        return "unauthorized_confirm", None

    if not redis_service.check_rate_limit(
        bucket=f"vpa_report:{reporter_key}",
        limit=settings.FORUM_RATE_LIMIT_PER_MIN,
        window_sec=60,
    ):
        return "rate_limited", None

    vpa_norm = payload.vpa.strip().lower()
    clean_reporter = sanitize_text(payload.reporter_id or reporter_key, 128)
    clean_category = sanitize_text(payload.category, 64)
    clean_desc = sanitize_text(payload.description, 2000)

    # Prevent duplicate reports from the same reporter for the same VPA
    report_id: Optional[int] = None
    try:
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
            category=clean_category,
            description=clean_desc,
            reporter_handle=clean_reporter,
            upvotes=1,
            verified=bool(payload.confirm_threat and is_authorized_confirmer),
            status="verified" if (payload.confirm_threat and is_authorized_confirmer) else "pending",
        )
        db.add(report)
        if payload.confirm_threat and is_authorized_confirmer:
            db.add(
                BlacklistAuditLog(
                    vpa=vpa_norm,
                    action="BLACKLIST",
                    reason=f"authorized_confirmation:{clean_category}",
                    triggered_by=clean_reporter,
                )
            )
        db.commit()
        db.refresh(report)
        report_id = report.id
    except Exception as exc:
        db.rollback()
        logger.warning("Supabase report insert failed gracefully: %s", exc)

    count = redis_service.increment_scam_report_counter(vpa_norm, clean_category)
    blacklisted = False

    if payload.confirm_threat and is_authorized_confirmer:
        redis_service.blacklist_vpa(vpa_norm, reason=f"confirmed_scam:{clean_category}")
        blacklisted = True
        classification = VpaClassification.REPORTED_SCAM
    else:
        redis_service.set_temporary_reputation(
            vpa_norm,
            status="temporary_warning",
            reason=f"community_report:{clean_category}",
            ttl_sec=3600,
        )
        classification = VpaClassification.SUSPICIOUS

    # Invalidate cached Supabase intelligence when reputation changes
    redis_service.invalidate_vpa_reputation_cache(vpa_norm)

    return (
        "ok",
        VpaReputationReportResponse(
            report_id=report_id,
            vpa=vpa_norm,
            classification=classification,
            community_report_count=count,
            source_verified=False,
            community_verified=blacklisted,
            blacklisted_in_redis=blacklisted or redis_service.is_vpa_blacklisted(vpa_norm),
            cache_invalidated=True,
        ),
    )
