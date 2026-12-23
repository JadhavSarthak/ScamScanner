"""FastAPI application entrypoint with CORS, structured logging, and exception handling."""

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import (
    analyze,
    forum,
    gemini,
    health,
    incidents,
    intelligence,
    report_1930,
    telemetry,
    threat_intelligence,
    transactions,
    upi_parser,
    vpa_reputation,
)
from app.core.config import get_settings
from app.core.logging import get_logger, setup_logging
from app.database.connection import dispose_db, init_db
from app.services.ml.ml_service import get_ml_service
from app.services.infrastructure.redis_service import get_redis_service
from app.services.ml.shap_service import get_shap_worker

settings = get_settings()
setup_logging("DEBUG" if settings.DEBUG else "INFO")
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize DB tables and warm up Redis, ONNX, and SHAP worker on startup."""
    logger.info("Starting %s v%s (%s)", settings.APP_NAME, settings.APP_VERSION, settings.ENVIRONMENT)
    if settings.ENVIRONMENT.lower() == "production":
        for sec_err in settings.validate_production_security():
            logger.warning("Production security warning: %s", sec_err)
    init_db()
    redis_svc = get_redis_service()
    get_ml_service()
    shap_worker = get_shap_worker()
    shap_worker.start()
    yield
    shap_worker.stop(timeout=2.0)
    redis_svc.close()
    dispose_db()
    logger.info("Shutting down %s", settings.APP_NAME)


def create_app() -> FastAPI:
    """Application factory."""
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Real-Time UPI Fraud Detection, Intervention & Crowdsourced "
            "Threat Intelligence Ecosystem Backend"
        ),
        lifespan=lifespan,
    )

    effective_origins = settings.get_effective_cors_origins()
    has_wildcard = any("*" in origin for origin in effective_origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=effective_origins,
        allow_origin_regex=(
            r"^chrome-extension://[a-z0-9]+$"
            if settings.CORS_ALLOW_CHROME_EXTENSIONS and not has_wildcard
            else None
        ),
        allow_credentials=not has_wildcard,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Centralized security headers & request size limit middleware
    @app.middleware("http")
    async def security_and_size_limit_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > settings.MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "error": "payload_too_large",
                            "detail": "Request body exceeds maximum allowed size.",
                        },
                    )
            except ValueError:
                pass

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith(settings.API_V1_PREFIX):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Centralized exception handlers
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=jsonable_encoder({
                "error": "validation_error",
                "detail": exc.errors(),
            }),
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        _request: Request, exc: HTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": "http_error",
                "detail": exc.detail,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception("Unhandled server error: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_server_error",
                "detail": "An unexpected error occurred.",
            },
        )

    # Root health endpoint
    app.include_router(health.router)

    # Versioned API v1 routers
    api_prefix = settings.API_V1_PREFIX
    app.include_router(health.router, prefix=api_prefix)
    app.include_router(upi_parser.router, prefix=api_prefix)
    app.include_router(vpa_reputation.router, prefix=api_prefix)
    app.include_router(transactions.router, prefix=api_prefix)
    app.include_router(threat_intelligence.router, prefix=api_prefix)
    app.include_router(incidents.router, prefix=api_prefix)
    app.include_router(telemetry.router, prefix=api_prefix)
    app.include_router(analyze.router, prefix=api_prefix)
    app.include_router(gemini.router, prefix=api_prefix)
    app.include_router(forum.router, prefix=api_prefix)
    app.include_router(intelligence.router, prefix=api_prefix)
    app.include_router(report_1930.router, prefix=api_prefix)

    return app


app = create_app()
