"""Gemini AI Secondary VPA Investigation API endpoint."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import verify_api_key
from app.database.connection import get_db
from app.schemas.gemini_intelligence import (
    GeminiVpaAnalyzeRequest,
    GeminiVpaIntelligenceResponse,
)
from app.services.gemini.gemini_service import (
    analyze_unknown_vpa,
    get_gemini_metrics,
    record_gemini_rate_limit_event,
)
from app.services.infrastructure.redis_service import get_redis_service

router = APIRouter(prefix="/gemini", tags=["Gemini VPA Intelligence"])


@router.post(
    "/analyze-vpa",
    response_model=GeminiVpaIntelligenceResponse,
    summary="Investigate an unknown VPA using database-first lookup and Gemini AI fallback",
    dependencies=[Depends(verify_api_key)],
)
async def analyze_vpa_with_gemini(
    payload: GeminiVpaAnalyzeRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> GeminiVpaIntelligenceResponse:
    """Run database-first VPA lookup (Redis -> Supabase -> Brand) with Gemini AI fallback."""
    settings = get_settings()
    redis_svc = get_redis_service()
    client_host = request.client.host if request.client else "unknown"
    rate_bucket = f"gemini:analyze:{client_host}"
    if not redis_svc.check_rate_limit(
        rate_bucket,
        limit=settings.GEMINI_RATE_LIMIT_PER_MIN,
        window_sec=60,
    ):
        record_gemini_rate_limit_event()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Gemini VPA analysis rate limit exceeded. Please retry later.",
        )

    return analyze_unknown_vpa(
        vpa=payload.vpa,
        context=payload.context,
        db=db,
        redis_service=redis_svc,
    )


@router.get(
    "/metrics",
    summary="Get Gemini VPA intelligence monitoring metrics",
    dependencies=[Depends(verify_api_key)],
)
async def gemini_metrics() -> dict:
    """Return non-sensitive Gemini request, cache, latency, and failure counters."""
    return get_gemini_metrics()
