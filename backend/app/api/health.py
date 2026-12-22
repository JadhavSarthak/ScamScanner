"""Health-check endpoints reporting core and optional AI/infra service readiness."""

from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter

from app.core.config import get_settings
from app.database.connection import check_db_health
from app.services.ml.ml_service import get_ml_service
from app.services.infrastructure.redis_service import get_redis_service

router = APIRouter(tags=["Health"])


def _build_health_payload() -> Dict[str, Any]:
    settings = get_settings()
    db_ok, db_detail = check_db_health()
    redis_ok, redis_detail = get_redis_service().ping()
    ml_service = get_ml_service()
    ml_ok = ml_service.model_available

    all_ok = db_ok and redis_ok and ml_ok
    return {
        "status": "healthy" if all_ok else "degraded",
        "service": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "dependencies": {
            "database": {"healthy": db_ok, "detail": db_detail},
            "redis": {"healthy": redis_ok, "detail": redis_detail},
            "ml_model": {
                "healthy": ml_ok,
                "detail": "loaded" if ml_ok else "unavailable (heuristic fallback active)",
                "metadata": ml_service.get_metadata() if ml_ok else None,
            },
            "shap": {
                "healthy": settings.SHAP_ENABLED,
                "detail": "enabled" if settings.SHAP_ENABLED else "disabled",
            },
        },
    }


@router.get("/health", summary="System health check")
def health_check() -> Dict[str, Any]:
    """Return service and dependency health status."""
    return _build_health_payload()
