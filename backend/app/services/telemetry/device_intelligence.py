"""Phase 11: Device Intelligence, SIM-Change, Odd-Hour & Per-User VPA History Service."""

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.database.models import (
    DeviceRecord,
    SimChangeRecord,
    TransactionTelemetry,
    UserVpaHistory,
)
from app.schemas.telemetry import DeviceRegisterRequest, DeviceResponse
from app.services.infrastructure.redis_service import RedisIntelligenceService

logger = get_logger(__name__)


def _protect_device_identifier(user_id: str, raw_device_id: Optional[str]) -> str:
    """Hash client-supplied identifier or generate a non-invasive server device ID."""
    if not raw_device_id:
        return f"dev_{uuid.uuid4().hex[:16]}"
    if raw_device_id.startswith("dev_") and len(raw_device_id) == 20:
        return raw_device_id
    digest = hashlib.sha256(f"{user_id}:{raw_device_id.strip()}".encode("utf-8")).hexdigest()
    return f"dev_{digest[:16]}"


def register_or_update_device(
    db: Session,
    user_id: str,
    payload: DeviceRegisterRequest,
    redis_service: RedisIntelligenceService,
) -> DeviceResponse:
    """Register a user's device or update last_seen_at without invasive fingerprinting."""
    protected_id = _protect_device_identifier(user_id, payload.device_id)
    now = datetime.now(timezone.utc)

    record = (
        db.query(DeviceRecord)
        .filter(
            DeviceRecord.user_id == user_id,
            DeviceRecord.device_id == protected_id,
        )
        .first()
    )
    is_new_device = record is None
    if record is None:
        record = DeviceRecord(
            user_id=user_id,
            device_id=protected_id,
            device_type=sanitize_text(payload.device_type, 32),
            browser_name=sanitize_text(payload.browser_name, 64)
            if payload.browser_name
            else None,
            operating_system=sanitize_text(payload.operating_system, 64)
            if payload.operating_system
            else None,
            first_seen_at=now,
            last_seen_at=now,
            is_active=True,
        )
        db.add(record)
    else:
        record.last_seen_at = now
        if payload.browser_name:
            record.browser_name = sanitize_text(payload.browser_name, 64)
        if payload.operating_system:
            record.operating_system = sanitize_text(payload.operating_system, 64)

    db.commit()
    db.refresh(record)

    # Detect device changes between sessions via Redis
    device_changed = False
    client = redis_service._client
    if client is not None:
        try:
            sess_key = f"device:last_session:{user_id}"
            prev_dev = client.get(sess_key)
            if prev_dev and prev_dev != protected_id:
                device_changed = True
            client.set(sess_key, protected_id, ex=86400 * 7)
        except Exception:
            pass

    return DeviceResponse(
        device_id=record.device_id,
        user_id=record.user_id,
        device_type=record.device_type,
        browser_name=record.browser_name,
        operating_system=record.operating_system,
        first_seen_at=record.first_seen_at,
        last_seen_at=record.last_seen_at,
        is_active=record.is_active,
        is_new_device=is_new_device,
        device_changed_since_last_session=device_changed,
    )


def list_user_devices(db: Session, user_id: str) -> List[DeviceRecord]:
    """List devices belonging exclusively to the authenticated user."""
    return (
        db.query(DeviceRecord)
        .filter(DeviceRecord.user_id == user_id, DeviceRecord.is_active.is_(True))
        .order_by(DeviceRecord.last_seen_at.desc())
        .all()
    )


def evaluate_device_for_transaction(
    db: Session,
    user_id: str,
    device_id: Optional[str],
    reference_dt: datetime,
) -> Tuple[str, Optional[float], int]:
    """Determine is_new_device and device tx count from stored DeviceRecord.

    Returns (status, is_new_device_float_or_None, device_tx_count) where status
    is 'ok', 'missing', or 'forbidden'.
    """
    if not device_id:
        return "missing", None, 0

    protected = _protect_device_identifier(user_id, device_id)
    record = (
        db.query(DeviceRecord)
        .filter(DeviceRecord.device_id.in_([device_id, protected]))
        .first()
    )
    if record is None:
        return "missing", None, 0
    if record.user_id != user_id:
        return "forbidden", None, 0

    dev_tx_count = (
        db.query(TransactionTelemetry)
        .filter(
            TransactionTelemetry.user_id == user_id,
            TransactionTelemetry.device_id == record.device_id,
        )
        .count()
    )
    first_seen = record.first_seen_at
    if first_seen.tzinfo is None:
        first_seen = first_seen.replace(tzinfo=timezone.utc)
    ref_utc = reference_dt if reference_dt.tzinfo else reference_dt.replace(tzinfo=timezone.utc)

    is_new = 1.0 if (dev_tx_count == 0 or (ref_utc - first_seen) <= timedelta(hours=24)) else 0.0
    return "ok", is_new, dev_tx_count


def record_verified_sim_change(
    db: Session,
    user_id: str,
    sim_changed_at: datetime,
    provider: str,
    verified: bool,
) -> SimChangeRecord:
    """Persist a verified SIM-change timestamp from a trusted provider."""
    ts = sim_changed_at if sim_changed_at.tzinfo else sim_changed_at.replace(tzinfo=timezone.utc)
    record = (
        db.query(SimChangeRecord)
        .filter(SimChangeRecord.user_id == user_id)
        .first()
    )
    if record is None:
        record = SimChangeRecord(
            user_id=user_id,
            last_verified_sim_change_at=ts,
            provider=sanitize_text(provider, 64),
            verified=verified,
        )
        db.add(record)
    else:
        record.last_verified_sim_change_at = ts
        record.provider = sanitize_text(provider, 64)
        record.verified = verified
    db.commit()
    db.refresh(record)
    return record


def compute_sim_changed_24h(
    db: Session,
    user_id: str,
    reference_dt: datetime,
) -> Optional[float]:
    """Compute sim_changed_24h strictly from verified SIM-change timestamps.

    Returns None when unavailable; never inferred from device/browser changes.
    """
    record = (
        db.query(SimChangeRecord)
        .filter(SimChangeRecord.user_id == user_id, SimChangeRecord.verified.is_(True))
        .first()
    )
    if record is None:
        return None

    changed_at = record.last_verified_sim_change_at
    if changed_at.tzinfo is None:
        changed_at = changed_at.replace(tzinfo=timezone.utc)
    ref_utc = reference_dt if reference_dt.tzinfo else reference_dt.replace(tzinfo=timezone.utc)
    delta = ref_utc - changed_at
    return 1.0 if timedelta(0) <= delta <= timedelta(hours=24) else 0.0


def check_and_record_user_vpa(
    db: Session,
    user_id: str,
    vpa: str,
    role: str,
) -> float:
    """Check whether a VPA is new for this authenticated user & role (SENDER vs RECEIVER)."""
    vpa_norm = vpa.strip().lower()
    now = datetime.now(timezone.utc)
    row = (
        db.query(UserVpaHistory)
        .filter(
            UserVpaHistory.user_id == user_id,
            UserVpaHistory.vpa == vpa_norm,
            UserVpaHistory.role == role,
        )
        .first()
    )
    if row is None:
        db.add(
            UserVpaHistory(
                user_id=user_id,
                vpa=vpa_norm,
                role=role,
                first_seen_at=now,
                last_seen_at=now,
                tx_count=1,
            )
        )
        db.commit()
        return 1.0

    row.tx_count += 1
    row.last_seen_at = now
    db.commit()
    return 0.0


def compute_is_odd_hour_tz(tx_dt: datetime, tz_name: Optional[str] = None) -> float:
    """Calculate odd-hour (00:00-05:00) using configured timezone (default Asia/Kolkata)."""
    settings = get_settings()
    tz = ZoneInfo(tz_name or settings.DEFAULT_TIMEZONE)
    aware_dt = tx_dt if tx_dt.tzinfo else tx_dt.replace(tzinfo=timezone.utc)
    local_dt = aware_dt.astimezone(tz)
    return 1.0 if 0 <= local_dt.hour < 5 else 0.0
