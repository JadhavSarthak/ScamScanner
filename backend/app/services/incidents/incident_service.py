"""Phase 8: Cybercrime Incident Management & Evidence Storage Service."""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.logging import get_logger
from app.core.security import sanitize_text
from app.database.models import (
    CybercrimeIncident,
    IncidentEvidence,
    IncidentStatusHistory,
    ThreatIntelligenceRecord,
    TransactionRecord,
)
from app.schemas.incidents import (
    EvidenceType,
    IncidentCreate,
    IncidentStatus,
    IncidentStatusUpdate,
)
from app.services.infrastructure.redis_service import RedisIntelligenceService
from app.services.vpa.vpa_validator import validate_vpa_security

logger = get_logger(__name__)

_ALLOWED_EVIDENCE_MIME: Dict[str, str] = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "application/pdf": "pdf",
    "text/plain": "txt",
}

_VALID_TRANSITIONS: Dict[str, set[str]] = {
    "SUBMITTED": {"UNDER_REVIEW", "DOSSIER_GENERATED", "REPORTED_TO_1930", "BANK_CONTACTED", "CLOSED"},
    "UNDER_REVIEW": {"DOSSIER_GENERATED", "REPORTED_TO_1930", "BANK_CONTACTED", "RESOLVED", "CLOSED"},
    "DOSSIER_GENERATED": {"REPORTED_TO_1930", "BANK_CONTACTED", "RESOLVED", "CLOSED"},
    "REPORTED_TO_1930": {"BANK_CONTACTED", "RESOLVED", "CLOSED"},
    "BANK_CONTACTED": {"REPORTED_TO_1930", "RESOLVED", "CLOSED"},
    "RESOLVED": {"CLOSED"},
    "CLOSED": set(),
}


def _get_evidence_dir() -> Path:
    settings = get_settings()
    out_dir = Path(settings.EVIDENCE_STORAGE_DIR)
    if not out_dir.is_absolute():
        out_dir = Path(__file__).resolve().parents[3] / settings.EVIDENCE_STORAGE_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def _cache_incident(
    redis_service: RedisIntelligenceService, incident: CybercrimeIncident
) -> None:
    client = redis_service._client
    if client is None:
        return
    try:
        ttl = get_settings().INCIDENT_CACHE_TTL_SEC
        payload = {
            "incident_id": incident.incident_id,
            "owner_id": incident.owner_id,
            "status": incident.status,
            "receiver_vpa": incident.receiver_vpa,
            "amount": incident.amount,
        }
        client.set(
            f"incident:cache:{incident.incident_id}",
            json.dumps(payload),
            ex=ttl,
        )
    except Exception as exc:
        logger.warning("Redis incident cache set failed: %s", exc)


def _invalidate_incident_cache(
    redis_service: RedisIntelligenceService, incident_id: str
) -> None:
    client = redis_service._client
    if client is None:
        return
    try:
        client.delete(f"incident:cache:{incident_id}")
    except Exception:
        pass


def create_incident(
    db: Session,
    payload: IncidentCreate,
    owner_id: str,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[CybercrimeIncident]]:
    """Validate, enrich with threat intelligence, and persist a cybercrime incident."""
    settings = get_settings()
    clean_owner = sanitize_text(owner_id, 128)

    if not redis_service.check_rate_limit(
        bucket=f"incident_create:{clean_owner}",
        limit=settings.FORUM_RATE_LIMIT_PER_MIN,
        window_sec=60,
    ):
        return "rate_limited", None

    recv_check = validate_vpa_security(payload.receiver_vpa)
    if not recv_check.syntactically_valid:
        return "invalid_receiver_vpa", None

    sender_norm: Optional[str] = None
    if payload.sender_vpa:
        sender_check = validate_vpa_security(payload.sender_vpa)
        if not sender_check.syntactically_valid:
            return "invalid_sender_vpa", None
        sender_norm = sender_check.normalized_comparison_vpa

    recv_norm = recv_check.normalized_comparison_vpa

    # Associate available threat intelligence & transaction audit data (no ML/SHAP)
    threat_snapshot: Dict[str, Any] = {
        "redis_blacklisted": redis_service.is_vpa_blacklisted(recv_norm),
        "redis_threat_record": redis_service.get_threat_vpa(recv_norm),
        "supabase_threat_verified": False,
        "recorded_tx_risk_tier": None,
    }
    try:
        threat_row = (
            db.query(ThreatIntelligenceRecord)
            .filter(
                ThreatIntelligenceRecord.vpa == recv_norm,
                ThreatIntelligenceRecord.is_active.is_(True),
            )
            .first()
        )
        if threat_row is not None:
            threat_snapshot["supabase_threat_verified"] = True
            threat_snapshot["scam_category"] = threat_row.scam_category
            threat_snapshot["source"] = threat_row.source

        if payload.transaction_id:
            tx_row = (
                db.query(TransactionRecord)
                .filter(TransactionRecord.tx_id == payload.transaction_id)
                .first()
            )
            if tx_row is not None:
                threat_snapshot["recorded_tx_risk_tier"] = tx_row.risk_tier
                threat_snapshot["recorded_tx_flags"] = tx_row.firewall_flags
    except Exception as exc:
        logger.warning("Threat snapshot lookup failed gracefully: %s", exc)

    incident_id = (
        f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    )
    incident = CybercrimeIncident(
        incident_id=incident_id,
        owner_id=clean_owner,
        victim_name=sanitize_text(payload.victim_name, 255),
        victim_contact=sanitize_text(payload.victim_contact, 64),
        amount=round(float(payload.amount), 2),
        sender_vpa=sender_norm,
        receiver_vpa=recv_norm,
        transaction_id=sanitize_text(payload.transaction_id, 64)
        if payload.transaction_id
        else None,
        utr=payload.utr.strip(),
        transaction_timestamp=sanitize_text(payload.transaction_timestamp, 64),
        bank_name=sanitize_text(payload.bank_name, 128),
        scam_category=sanitize_text(payload.scam_category, 64),
        incident_description=sanitize_text(payload.incident_description, 2000),
        evidence_references=[
            sanitize_text(ref, 256) for ref in payload.evidence_references if ref.strip()
        ],
        threat_intel_snapshot=threat_snapshot,
        status=IncidentStatus.SUBMITTED.value,
    )
    db.add(incident)
    db.add(
        IncidentStatusHistory(
            incident_id=incident_id,
            previous_status="NONE",
            new_status=IncidentStatus.SUBMITTED.value,
            changed_by=clean_owner,
            notes="Incident registered.",
        )
    )
    db.commit()
    db.refresh(incident)

    _cache_incident(redis_service, incident)
    logger.info("Registered incident=%s vpa=%s", incident_id, recv_norm)
    return "ok", incident


def get_incident_for_caller(
    db: Session,
    incident_id: str,
    caller_id: str,
    is_admin: bool = False,
) -> Tuple[str, Optional[CybercrimeIncident]]:
    """Retrieve incident while enforcing owner-scoped access control."""
    incident = (
        db.query(CybercrimeIncident)
        .filter(CybercrimeIncident.incident_id == incident_id)
        .first()
    )
    if incident is None:
        return "not_found", None
    if not is_admin and incident.owner_id != caller_id:
        return "forbidden", None
    return "ok", incident


def list_incidents_for_caller(
    db: Session,
    caller_id: str,
    is_admin: bool = False,
    page: int = 1,
    page_size: int = 20,
) -> Tuple[List[CybercrimeIncident], int]:
    """Return paginated incidents scoped to caller (or all for admin)."""
    query = db.query(CybercrimeIncident)
    if not is_admin:
        query = query.filter(CybercrimeIncident.owner_id == caller_id)
    total = query.count()
    items = (
        query.order_by(CybercrimeIncident.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return items, total


def update_incident_status(
    db: Session,
    incident_id: str,
    payload: IncidentStatusUpdate,
    caller_id: str,
    is_admin: bool,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[CybercrimeIncident]]:
    """Transition incident status and record audit history."""
    outcome, incident = get_incident_for_caller(db, incident_id, caller_id, is_admin)
    if outcome != "ok" or incident is None:
        return outcome, None

    prev = incident.status
    target = payload.status.value
    if prev != target and target not in _VALID_TRANSITIONS.get(prev, set()):
        return "invalid_transition", None

    incident.status = target
    db.add(
        IncidentStatusHistory(
            incident_id=incident.incident_id,
            previous_status=prev,
            new_status=target,
            changed_by=sanitize_text(caller_id, 128),
            notes=sanitize_text(payload.notes, 1000) if payload.notes else None,
        )
    )
    db.commit()
    db.refresh(incident)
    _invalidate_incident_cache(redis_service, incident.incident_id)
    return "ok", incident


def _matches_magic_bytes(content_type: str, data: bytes) -> bool:
    """Verify actual file signature matches claimed MIME type."""
    ct = content_type.lower()
    if ct == "image/png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ct == "image/jpeg":
        return data.startswith(b"\xff\xd8\xff")
    if ct == "application/pdf":
        return data.startswith(b"%PDF-")
    if ct == "text/plain":
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    return False


def attach_evidence_file(
    db: Session,
    incident_id: str,
    evidence_type: EvidenceType,
    content_type: str,
    file_bytes: bytes,
    caller_id: str,
    is_admin: bool,
) -> Tuple[str, Optional[IncidentEvidence]]:
    """Validate MIME type, magic bytes & size, store in object storage, and record metadata."""
    settings = get_settings()
    outcome, incident = get_incident_for_caller(db, incident_id, caller_id, is_admin)
    if outcome != "ok" or incident is None:
        return outcome, None

    ext = _ALLOWED_EVIDENCE_MIME.get(content_type.lower())
    if ext is None:
        return "invalid_file_type", None

    if len(file_bytes) == 0 or len(file_bytes) > settings.MAX_EVIDENCE_SIZE_BYTES:
        return "invalid_file_size", None

    if not _matches_magic_bytes(content_type, file_bytes):
        return "invalid_file_type", None

    digest = hashlib.sha256(file_bytes).hexdigest()
    object_key = f"{incident.incident_id}_{uuid.uuid4().hex[:12]}.{ext}"
    target_path = _get_evidence_dir() / Path(object_key).name
    target_path.write_bytes(file_bytes)

    record = IncidentEvidence(
        incident_id=incident.incident_id,
        evidence_type=evidence_type.value,
        storage_object_key=object_key,
        content_type=content_type.lower(),
        size_bytes=len(file_bytes),
        sha256_digest=digest,
        metadata_summary={"stored_in": "object_storage"},
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return "ok", record
