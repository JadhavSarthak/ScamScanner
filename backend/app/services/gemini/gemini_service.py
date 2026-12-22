"""Gemini AI Secondary VPA Intelligence & Investigation Service."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from typing import Any, Dict, List, Optional

from google import genai
from google.genai import types
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.database.models import BrandRegistry, MerchantRegistry
from app.schemas.brand_detector import BrandDetectionResult
from app.schemas.gemini_intelligence import (
    GeminiAnalysisStatus,
    GeminiConfidence,
    GeminiModelRawOutput,
    GeminiRiskAssessment,
    GeminiVpaIntelligenceResponse,
)
from app.schemas.vpa_reputation import VpaClassification, VpaReputationLookupResponse
from app.services.vpa.brand_detector import detect_brand_impersonation
from app.services.infrastructure.redis_service import RedisIntelligenceService, get_redis_service
from app.services.intelligence.vpa_reputation_engine import lookup_vpa_reputation
from app.services.vpa.vpa_validator import validate_vpa_security

logger = get_logger(__name__)

_STANDARD_LIMITATIONS = [
    "AI heuristic analysis only; does not verify bank account existence, ownership, or NPCI registration.",
    "Assessment is based on VPA lexical structure, Unicode patterns, and backend brand context.",
]

_metrics_lock = threading.Lock()
_metrics: Dict[str, Any] = {
    "requests_total": 0,
    "cache_hits": 0,
    "cache_misses": 0,
    "skipped_known_total": 0,
    "failures_total": 0,
    "rate_limited_total": 0,
    "total_latency_ms": 0.0,
    "status_counts": {},
}

_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="gemini-vpa")


def _record_metric(
    status: GeminiAnalysisStatus,
    latency_ms: float,
    *,
    cache_hit: bool = False,
    cache_miss: bool = False,
    skipped_known: bool = False,
    failure: bool = False,
    rate_limited: bool = False,
) -> None:
    with _metrics_lock:
        _metrics["requests_total"] += 1
        _metrics["total_latency_ms"] += latency_ms
        if cache_hit:
            _metrics["cache_hits"] += 1
        if cache_miss:
            _metrics["cache_misses"] += 1
        if skipped_known:
            _metrics["skipped_known_total"] += 1
        if failure:
            _metrics["failures_total"] += 1
        if rate_limited:
            _metrics["rate_limited_total"] += 1
        counts = _metrics["status_counts"]
        counts[status.value] = counts.get(status.value, 0) + 1


def record_gemini_rate_limit_event() -> None:
    """Increment rate-limit monitoring counter when API rate limit triggers."""
    with _metrics_lock:
        _metrics["rate_limited_total"] += 1


def get_gemini_metrics() -> Dict[str, Any]:
    """Return thread-safe snapshot of Gemini monitoring metrics."""
    with _metrics_lock:
        total = _metrics["requests_total"]
        avg_latency = round(_metrics["total_latency_ms"] / total, 3) if total > 0 else 0.0
        return {
            "requests_total": total,
            "cache_hits": _metrics["cache_hits"],
            "cache_misses": _metrics["cache_misses"],
            "skipped_known_total": _metrics["skipped_known_total"],
            "failures_total": _metrics["failures_total"],
            "rate_limited_total": _metrics["rate_limited_total"],
            "avg_latency_ms": avg_latency,
            "status_counts": dict(_metrics["status_counts"]),
        }


def reset_gemini_metrics() -> None:
    """Reset Gemini metrics (primarily for automated tests)."""
    with _metrics_lock:
        _metrics["requests_total"] = 0
        _metrics["cache_hits"] = 0
        _metrics["cache_misses"] = 0
        _metrics["skipped_known_total"] = 0
        _metrics["failures_total"] = 0
        _metrics["rate_limited_total"] = 0
        _metrics["total_latency_ms"] = 0.0
        _metrics["status_counts"] = {}


def _sanitize_context(context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Filter context to non-sensitive, bounded investigation fields."""
    if not context:
        return {}
    allowed_keys = {
        "intent_type",
        "intent_source",
        "amount",
        "currency",
        "payee_name",
        "mc",
        "public_evidence",
    }
    cleaned: Dict[str, Any] = {}
    for key in allowed_keys:
        if key in context and context[key] is not None:
            val = context[key]
            if isinstance(val, str):
                cleaned[key] = sanitize_text(val, max_length=200)
            elif isinstance(val, (int, float, bool)):
                cleaned[key] = val
    return cleaned


def _lookup_merchant_and_brand_db(
    db: Optional[Session],
    vpa_norm: str,
) -> tuple[Optional[MerchantRegistry], Optional[BrandRegistry], bool]:
    """Query Supabase merchant_registry and brand_registry gracefully."""
    if db is None:
        return None, None, True
    merchant_row: Optional[MerchantRegistry] = None
    brand_row: Optional[BrandRegistry] = None
    db_ok = True
    try:
        merchant_row = (
            db.query(MerchantRegistry)
            .filter(MerchantRegistry.vpa == vpa_norm)
            .first()
        )
        local_prefix = vpa_norm.split("@", 1)[0].split(".")[0].split("-")[0]
        if local_prefix:
            brand_row = (
                db.query(BrandRegistry)
                .filter(BrandRegistry.brand_key == local_prefix)
                .first()
            )
    except Exception as exc:
        db_ok = False
        logger.warning("Database lookup for merchant/brand registry failed: %s", exc)
        try:
            db.rollback()
        except Exception:
            pass
    return merchant_row, brand_row, db_ok


def _build_investigation_prompt(
    vpa_norm: str,
    unicode_indicators: List[str],
    brand_analysis: BrandDetectionResult,
    brand_db_row: Optional[BrandRegistry],
    safe_context: Dict[str, Any],
) -> str:
    """Construct a strict, grounded prompt for Gemini VPA lexical investigation."""
    backend_evidence = {
        "vpa": vpa_norm,
        "unicode_risk_indicators": unicode_indicators,
        "backend_brand_similarity": {
            "matched_brand": brand_analysis.matched_brand,
            "similarity_score": brand_analysis.similarity_score,
            "brand_category": brand_analysis.brand_category,
            "suspicious_tokens": brand_analysis.suspicious_tokens,
            "status": brand_analysis.status,
        },
        "brand_registry_match": (
            {
                "brand_key": brand_db_row.brand_key,
                "official_name": brand_db_row.official_name,
                "category": brand_db_row.category,
                "is_verified_source": bool(brand_db_row.is_verified_source),
            }
            if brand_db_row is not None
            else None
        ),
        "context": safe_context,
    }

    return (
        "You are a cybersecurity analyst evaluating an unknown UPI Virtual Payment Address (VPA) "
        "for potential phishing, brand impersonation, or suspicious naming patterns.\n"
        "STRICT RULES:\n"
        "1. NEVER claim or infer that the VPA exists, is registered with NPCI/a bank, or belongs to a real person/business.\n"
        "2. NEVER invent transaction history or bank verification.\n"
        "3. Unknown or unfamiliar VPAs are NOT automatically fraudulent; only flag suspicious lexical/phishing/impersonation signals.\n"
        "4. Return ONLY valid JSON matching this exact schema:\n"
        "{\n"
        '  "risk_assessment": "UNKNOWN" | "LOW_RISK" | "SUSPICIOUS" | "HIGH_RISK",\n'
        '  "risk_score": <float between 0.0 and 1.0>,\n'
        '  "brand_impersonation": <boolean>,\n'
        '  "suspicious_patterns": [<string>, ...],\n'
        '  "explanation": "<concise explanation of detected indicators>",\n'
        '  "confidence": "LOW" | "MEDIUM" | "HIGH",\n'
        '  "limitations": [<string>, ...]\n'
        "}\n\n"
        f"INPUT_EVIDENCE:\n{json.dumps(backend_evidence, ensure_ascii=True)}"
    )


def _call_gemini_sdk(model_name: str, api_key: str, prompt: str) -> str:
    """Invoke official google-genai SDK synchronously (executed under timeout wrapper)."""
    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model=model_name,
        contents=prompt,
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            temperature=0.1,
        ),
    )
    return response.text or ""


def _strip_json_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


def _classify_sdk_exception(exc: Exception) -> GeminiAnalysisStatus:
    msg = str(exc).lower()
    if isinstance(exc, (TimeoutError, FuturesTimeoutError)) or "timeout" in msg or "timed out" in msg:
        return GeminiAnalysisStatus.TIMEOUT
    if "429" in msg or "resource_exhausted" in msg or "quota" in msg or "rate limit" in msg:
        return GeminiAnalysisStatus.QUOTA_EXHAUSTED
    return GeminiAnalysisStatus.UNAVAILABLE


def analyze_unknown_vpa(
    vpa: str,
    context: Optional[Dict[str, Any]] = None,
    *,
    db: Optional[Session] = None,
    redis_service: Optional[RedisIntelligenceService] = None,
    reputation: Optional[VpaReputationLookupResponse] = None,
    brand_analysis: Optional[BrandDetectionResult] = None,
) -> GeminiVpaIntelligenceResponse:
    """Database-first VPA intelligence lookup with Gemini AI fallback for unknown VPAs."""
    start_ns = time.perf_counter_ns()
    settings = get_settings()
    redis_svc = redis_service or get_redis_service()

    # 1. Validate VPA syntax
    vpa_check = validate_vpa_security(vpa)
    if not vpa_check.syntactically_valid:
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        _record_metric(GeminiAnalysisStatus.INVALID_VPA, latency_ms, failure=True)
        return GeminiVpaIntelligenceResponse(
            vpa=(vpa or "").strip().lower(),
            analysis_status=GeminiAnalysisStatus.INVALID_VPA,
            risk_assessment=GeminiRiskAssessment.UNKNOWN,
            risk_score=0.0,
            explanation="VPA failed syntactic validation; Gemini investigation skipped.",
            confidence=GeminiConfidence.LOW,
            ownership_verified=False,
            account_exists_verified=False,
            limitations=["Invalid VPA format."],
            latency_ms=latency_ms,
        )

    vpa_norm = vpa_check.normalized_comparison_vpa

    # 2. Database-First Lookup Priority:
    #    (a) Redis reputation cache & blacklist + Supabase vpa_intelligence_records
    rep = reputation
    if rep is None and db is not None:
        rep, _ = lookup_vpa_reputation(db, vpa_norm, redis_svc)
    elif rep is None:
        # Check Redis blacklist/cache even without DB session
        is_bl = redis_svc.is_vpa_blacklisted(vpa_norm)
        cached_rep = redis_svc.get_cached_vpa_intelligence(vpa_norm)
        if is_bl or cached_rep is not None:
            rep = VpaReputationLookupResponse(
                vpa=vpa_norm,
                classification=VpaClassification(
                    "REPORTED_SCAM" if is_bl else cached_rep.get("classification", "UNKNOWN")
                ),
                source=(cached_rep or {}).get("source"),
                source_verified=bool((cached_rep or {}).get("source_verified", False)),
                is_blacklisted=is_bl,
                cache_hit=cached_rep is not None,
                redis_available=redis_svc._redis_available,
                supabase_available=False,
            )

    #    (b) Supabase merchant_registry and brand_registry
    merchant_row, brand_db_row, _ = _lookup_merchant_and_brand_db(db, vpa_norm)

    #    (c) Brand similarity via brand_detector
    brand_res = brand_analysis or detect_brand_impersonation(vpa_norm)

    is_synthetic = bool(
        rep is not None
        and not rep.source_verified
        and rep.source
        and "synthetic" in rep.source.lower()
    )
    authoritative_known = bool(
        (rep is not None and (rep.is_blacklisted or rep.source_verified or rep.classification == VpaClassification.REPORTED_SCAM))
        or (merchant_row is not None and bool(merchant_row.source_verified))
    )

    db_summary: Dict[str, Any] = {
        "reputation_classification": rep.classification.value if rep else "UNKNOWN",
        "reputation_source": rep.source if rep else None,
        "reputation_source_verified": bool(rep.source_verified) if rep else False,
        "is_blacklisted": bool(rep.is_blacklisted) if rep else False,
        "merchant_registry_match": merchant_row is not None,
        "merchant_source_verified": bool(merchant_row.source_verified) if merchant_row else False,
        "synthetic_unverified": is_synthetic,
        "brand_similarity_status": brand_res.status,
    }

    if authoritative_known:
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        _record_metric(GeminiAnalysisStatus.SKIPPED_KNOWN_VPA, latency_ms, skipped_known=True)
        if rep is not None and (rep.is_blacklisted or rep.classification == VpaClassification.REPORTED_SCAM):
            assessment = GeminiRiskAssessment.HIGH_RISK
            score = 0.95
            explanation = "Authoritative blacklist or confirmed scam record found in database/Redis; Gemini skipped."
        else:
            assessment = GeminiRiskAssessment.LOW_RISK
            score = 0.05
            explanation = "Authoritative verified source record found in database; Gemini skipped."
        return GeminiVpaIntelligenceResponse(
            vpa=vpa_norm,
            analysis_status=GeminiAnalysisStatus.SKIPPED_KNOWN_VPA,
            risk_assessment=assessment,
            risk_score=score,
            brand_impersonation=brand_res.status == "HIGH_SIMILARITY_SUSPICIOUS",
            explanation=explanation,
            confidence=GeminiConfidence.HIGH,
            ownership_verified=False,
            account_exists_verified=False,
            source="DATABASE_FIRST",
            limitations=["Authoritative database/Redis intelligence used; Gemini invocation skipped."],
            latency_ms=latency_ms,
            database_lookup_summary=db_summary,
        )

    # 3. Check Redis Gemini Cache (gemini:vpa:{normalized_vpa})
    cached_gemini = redis_svc.get_cached_gemini_vpa(vpa_norm)
    if cached_gemini is not None:
        try:
            cached_resp = GeminiVpaIntelligenceResponse.model_validate(
                {
                    **cached_gemini,
                    "vpa": vpa_norm,
                    "ownership_verified": False,
                    "account_exists_verified": False,
                    "cache_hit": True,
                }
            )
            latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
            cached_resp.latency_ms = latency_ms
            cached_resp.database_lookup_summary = db_summary
            _record_metric(GeminiAnalysisStatus.COMPLETED, latency_ms, cache_hit=True)
            return cached_resp
        except ValidationError:
            redis_svc.invalidate_gemini_vpa_cache(vpa_norm)

    # 4. Check Gemini availability & configuration
    if not settings.GEMINI_ENABLED:
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        _record_metric(GeminiAnalysisStatus.DISABLED, latency_ms, cache_miss=True)
        return GeminiVpaIntelligenceResponse(
            vpa=vpa_norm,
            analysis_status=GeminiAnalysisStatus.DISABLED,
            explanation="Gemini AI secondary investigation is disabled in configuration.",
            limitations=_STANDARD_LIMITATIONS,
            latency_ms=latency_ms,
            database_lookup_summary=db_summary,
        )

    if not settings.GEMINI_API_KEY:
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        _record_metric(GeminiAnalysisStatus.UNAVAILABLE, latency_ms, cache_miss=True, failure=True)
        return GeminiVpaIntelligenceResponse(
            vpa=vpa_norm,
            analysis_status=GeminiAnalysisStatus.UNAVAILABLE,
            explanation="Gemini AI API key is not configured; falling back to deterministic and ML checks.",
            limitations=_STANDARD_LIMITATIONS,
            latency_ms=latency_ms,
            database_lookup_summary=db_summary,
        )

    # 5. Invoke Gemini SDK with strict timeout and structured JSON validation
    safe_context = _sanitize_context(context)
    prompt = _build_investigation_prompt(
        vpa_norm=vpa_norm,
        unicode_indicators=list(vpa_check.unicode_risk_indicators),
        brand_analysis=brand_res,
        brand_db_row=brand_db_row,
        safe_context=safe_context,
    )

    try:
        future = _executor.submit(
            _call_gemini_sdk,
            settings.GEMINI_MODEL,
            settings.GEMINI_API_KEY,
            prompt,
        )
        raw_text = future.result(timeout=settings.GEMINI_TIMEOUT_SEC)
    except Exception as exc:
        err_status = _classify_sdk_exception(exc)
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        _record_metric(
            err_status,
            latency_ms,
            cache_miss=True,
            failure=True,
            rate_limited=(err_status == GeminiAnalysisStatus.QUOTA_EXHAUSTED),
        )
        logger.warning(
            "Gemini VPA analysis failed status=%s latency_ms=%.2f error_type=%s",
            err_status.value,
            latency_ms,
            type(exc).__name__,
        )
        return GeminiVpaIntelligenceResponse(
            vpa=vpa_norm,
            analysis_status=err_status,
            explanation=f"Gemini AI analysis unavailable ({err_status.value}); deterministic and ML checks remain active.",
            limitations=_STANDARD_LIMITATIONS,
            latency_ms=latency_ms,
            database_lookup_summary=db_summary,
        )

    # 6. Validate model-generated JSON strictly
    try:
        parsed_json = json.loads(_strip_json_fences(raw_text))
        validated = GeminiModelRawOutput.model_validate(parsed_json)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)
        _record_metric(GeminiAnalysisStatus.INVALID_OUTPUT, latency_ms, cache_miss=True, failure=True)
        logger.warning("Gemini returned invalid structured JSON: %s", type(exc).__name__)
        return GeminiVpaIntelligenceResponse(
            vpa=vpa_norm,
            analysis_status=GeminiAnalysisStatus.INVALID_OUTPUT,
            explanation="Gemini response failed structured JSON validation and was rejected.",
            limitations=_STANDARD_LIMITATIONS,
            latency_ms=latency_ms,
            database_lookup_summary=db_summary,
        )

    limitations = list(dict.fromkeys([*validated.limitations, *_STANDARD_LIMITATIONS]))
    latency_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)

    result = GeminiVpaIntelligenceResponse(
        vpa=vpa_norm,
        analysis_status=GeminiAnalysisStatus.COMPLETED,
        risk_assessment=validated.risk_assessment,
        risk_score=round(validated.risk_score, 4),
        brand_impersonation=validated.brand_impersonation,
        suspicious_patterns=[sanitize_text(p, 120) for p in validated.suspicious_patterns],
        explanation=sanitize_text(validated.explanation, 1500),
        confidence=validated.confidence,
        ownership_verified=False,
        account_exists_verified=False,
        source="GEMINI_AI",
        limitations=limitations,
        cache_hit=False,
        latency_ms=latency_ms,
        database_lookup_summary=db_summary,
    )

    # 7. Cache only validated COMPLETED responses
    redis_svc.cache_gemini_vpa(
        vpa_norm,
        result.model_dump(mode="json", exclude={"database_lookup_summary", "cache_hit", "latency_ms"}),
        ttl_sec=settings.GEMINI_CACHE_TTL_SEC,
    )
    _record_metric(GeminiAnalysisStatus.COMPLETED, latency_ms, cache_miss=True)
    logger.info(
        "Gemini VPA analysis completed status=%s assessment=%s cache_hit=false latency_ms=%.2f",
        result.analysis_status.value,
        result.risk_assessment.value,
        latency_ms,
    )
    return result
