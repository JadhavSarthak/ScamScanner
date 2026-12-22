"""Phase 11 API routes: Device Intelligence & ML Feature Telemetry Collection."""

import hmac
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import bearer_scheme, get_current_user_id
from app.database.connection import get_db
from app.schemas.telemetry import (
    DeviceListResponse,
    DeviceRegisterRequest,
    DeviceResponse,
    FeatureVectorResponse,
    SimChangeResponse,
    SimChangeTelemetryRequest,
    TransactionTelemetryRequest,
)
from app.services.telemetry.device_intelligence import (
    compute_sim_changed_24h,
    list_user_devices,
    record_verified_sim_change,
    register_or_update_device,
)
from app.services.ml.ml_feature_builder import (
    collect_and_score_transaction_telemetry,
    get_telemetry_features_for_user,
)
from app.services.infrastructure.redis_service import get_redis_service

router = APIRouter(tags=["Device Intelligence & ML Telemetry"])


@router.post(
    "/devices/register",
    response_model=DeviceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register or update an authenticated user's device",
)
def register_device_endpoint(
    payload: DeviceRegisterRequest,
    user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
) -> DeviceResponse:
    """Register device against JWT-authenticated user without invasive fingerprinting."""
    return register_or_update_device(db, user_id, payload, get_redis_service())


@router.get(
    "/devices",
    response_model=DeviceListResponse,
    summary="List devices belonging to the authenticated user",
)
def list_devices_endpoint(
    user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
) -> DeviceListResponse:
    """Return active devices owned by the JWT-authenticated user."""
    rows = list_user_devices(db, user_id)
    items = [DeviceResponse.model_validate(r) for r in rows]
    return DeviceListResponse(devices=items, count=len(items))


@router.post(
    "/telemetry/sim-change",
    response_model=SimChangeResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Record a verified SIM-change timestamp from a trusted client or provider",
)
def record_sim_change_endpoint(
    payload: SimChangeTelemetryRequest,
    x_api_key: Optional[str] = Header(default=None),
    credentials: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
    db: Session = Depends(get_db),
) -> SimChangeResponse:
    """Accept SIM-change telemetry only from a trusted API-key provider or matching JWT user."""
    settings = get_settings()
    valid_provider_key = bool(
        settings.API_KEY
        and x_api_key
        and hmac.compare_digest(x_api_key, settings.API_KEY)
    )
    if not valid_provider_key:
        if not settings.SECRET_KEY or credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Trusted API key or Bearer JWT required.",
            )
        try:
            decoded = jwt.decode(
                credentials.credentials,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            jwt_user = decoded.get("sub")
        except JWTError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid JWT token.",
            )
        if jwt_user != payload.user_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot record SIM-change telemetry for another user.",
            )

    record = record_verified_sim_change(
        db=db,
        user_id=payload.user_id,
        sim_changed_at=payload.sim_changed_at,
        provider=payload.provider,
        verified=payload.verified,
    )
    sim_24h = compute_sim_changed_24h(db, payload.user_id, datetime.now(timezone.utc))
    return SimChangeResponse(
        user_id=record.user_id,
        last_verified_sim_change_at=record.last_verified_sim_change_at,
        provider=record.provider,
        sim_changed_24h=bool(sim_24h == 1.0),
    )


@router.post(
    "/telemetry/transaction",
    response_model=FeatureVectorResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Collect 12-feature ML telemetry and run ONNX only if complete",
)
def collect_transaction_telemetry_endpoint(
    payload: TransactionTelemetryRequest,
    user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
) -> FeatureVectorResponse:
    """Collect real telemetry, build 12-feature vector, and score if no features are missing."""
    outcome, result = collect_and_score_transaction_telemetry(
        db=db,
        user_id=user_id,
        payload=payload,
        redis_service=get_redis_service(),
    )
    if outcome == "rate_limited":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Telemetry rate limit exceeded.",
        )
    if outcome == "duplicate":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Duplicate transaction_id '{payload.transaction_id}'.",
        )
    if outcome == "forbidden_device":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device does not belong to the authenticated user.",
        )
    return result  # type: ignore[return-value]


@router.get(
    "/telemetry/features/{transaction_id}",
    response_model=FeatureVectorResponse,
    summary="Retrieve collected 12-feature ML vector for a transaction",
)
def get_telemetry_features_endpoint(
    transaction_id: str,
    user_id: str = Depends(get_current_user_id),
    db: Session = Depends(get_db),
) -> FeatureVectorResponse:
    """Return collected 12-feature vector and provenance (owner only)."""
    outcome, result = get_telemetry_features_for_user(db, transaction_id, user_id)
    if outcome == "not_found":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Telemetry for '{transaction_id}' not found.",
        )
    if outcome == "forbidden" or result is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: transaction telemetry belongs to another user.",
        )
    return result
