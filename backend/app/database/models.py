"""SQLAlchemy ORM models for transactions, scam reports, SHAP audits, and 1930 dossiers."""

from datetime import datetime, timezone
from typing import Any, Dict, List

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.database.connection import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TransactionRecord(Base):
    """Audit log of analyzed UPI transactions."""

    __tablename__ = "transaction_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    tx_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    vpa: Mapped[str] = mapped_column(String(255), index=True)
    sanitized_pn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    amount: Mapped[float] = mapped_column(Float, default=0.0)
    intent_type: Mapped[str] = mapped_column(String(32), default="pay")
    intent_source: Mapped[str] = mapped_column(String(128), default="unknown")
    risk_score: Mapped[float] = mapped_column(Float)
    risk_tier: Mapped[str] = mapped_column(String(16), index=True)
    firewall_flags: Mapped[List[str]] = mapped_column(JSON, default=list)
    ml_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ScamReport(Base):
    """Crowdsourced community scam reports."""

    __tablename__ = "scam_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vpa: Mapped[str] = mapped_column(String(255), index=True)
    qr_hash: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(64), index=True)
    description: Mapped[str] = mapped_column(Text)
    reporter_handle: Mapped[str] = mapped_column(String(128), default="anonymous")
    transaction_ref: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    utr: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    amount: Mapped[float | None] = mapped_column(Float, nullable=True)
    upvotes: Mapped[int] = mapped_column(Integer, default=1)
    suspicious_votes: Mapped[int] = mapped_column(Integer, default=0)
    legitimate_votes: Mapped[int] = mapped_column(Integer, default=0)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    verification_status: Mapped[str] = mapped_column(String(48), default="unverified", index=True)
    moderation_status: Mapped[str] = mapped_column(String(32), default="PENDING", index=True)
    evidence_metadata: Mapped[Dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class ScamReportVote(Base):
    """Tracks unique community votes per report to prevent duplicate voting."""

    __tablename__ = "scam_report_votes"
    __table_args__ = (
        UniqueConstraint("report_id", "voter_id", name="uq_report_voter"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    report_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scam_reports.id", ondelete="CASCADE"), index=True
    )
    voter_id: Mapped[str] = mapped_column(String(128), index=True)
    vote_type: Mapped[str] = mapped_column(String(16), default="SUSPICIOUS")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ShapExplanation(Base):
    """Asynchronous SHAP feature attributions for audited transactions."""

    __tablename__ = "shap_explanations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    tx_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    top_features: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    base_value: Mapped[float] = mapped_column(Float, default=0.0)
    prediction_score: Mapped[float] = mapped_column(Float, default=0.0)
    model_version: Mapped[str] = mapped_column(String(64), default="lgbm-onnx-v1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Report1930Dossier(Base):
    """Generated supporting 1930 incident dossier metadata."""

    __tablename__ = "report_1930_dossiers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    dossier_number: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    incident_description: Mapped[str] = mapped_column(Text, default="")
    victim_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    victim_phone: Mapped[str | None] = mapped_column(String(32), nullable=True)
    victim_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    bank_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    utr: Mapped[str] = mapped_column(String(32), index=True)
    receiver_vpa: Mapped[str] = mapped_column(String(255), index=True)
    amount: Mapped[float] = mapped_column(Float)
    incident_timestamp: Mapped[str] = mapped_column(String(64))
    scam_category: Mapped[str] = mapped_column(String(64), default="Suspected UPI Fraud")
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_indicators: Mapped[List[str]] = mapped_column(JSON, default=list)
    evidence_references: Mapped[List[str]] = mapped_column(JSON, default=list)
    shap_summary: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    pdf_filename: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class BlacklistAuditLog(Base):
    """Immutable audit trail for VPA blacklist and containment modifications."""

    __tablename__ = "blacklist_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vpa: Mapped[str] = mapped_column(String(255), index=True)
    action: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(String(255))
    triggered_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class VpaIntelligenceRecord(Base):
    """Authoritative or curated VPA intelligence records stored in Supabase PostgreSQL."""

    __tablename__ = "vpa_intelligence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vpa: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    classification: Mapped[str] = mapped_column(String(64), default="UNKNOWN")
    source: Mapped[str] = mapped_column(String(128), default="supabase_registry")
    source_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class ThreatIntelligenceRecord(Base):
    """Moderator-approved crowdsourced threat intelligence entries."""

    __tablename__ = "threat_intelligence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vpa: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    scam_category: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(64), default="community_moderated")
    confidence_level: Mapped[str] = mapped_column(String(32), default="MODERATOR_APPROVED")
    approved_report_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("scam_reports.id", ondelete="SET NULL"), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    approved_by: Mapped[str] = mapped_column(String(128))
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class ReportModeration(Base):
    """Immutable moderation audit history for scam reports."""

    __tablename__ = "report_moderations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    report_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("scam_reports.id", ondelete="CASCADE"), index=True
    )
    moderator_id: Mapped[str] = mapped_column(String(128), index=True)
    action: Mapped[str] = mapped_column(String(32), index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    previous_status: Mapped[str] = mapped_column(String(32))
    new_status: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CybercrimeIncident(Base):
    """Phase 8: Persistent cybercrime incident report."""

    __tablename__ = "cybercrime_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    owner_id: Mapped[str] = mapped_column(String(128), index=True)
    victim_name: Mapped[str] = mapped_column(String(255))
    victim_contact: Mapped[str] = mapped_column(String(64))
    amount: Mapped[float] = mapped_column(Float)
    sender_vpa: Mapped[str | None] = mapped_column(String(255), nullable=True)
    receiver_vpa: Mapped[str] = mapped_column(String(255), index=True)
    transaction_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    utr: Mapped[str] = mapped_column(String(32), index=True)
    transaction_timestamp: Mapped[str] = mapped_column(String(64))
    bank_name: Mapped[str] = mapped_column(String(128))
    scam_category: Mapped[str] = mapped_column(String(64), index=True)
    incident_description: Mapped[str] = mapped_column(Text)
    evidence_references: Mapped[List[str]] = mapped_column(JSON, default=list)
    threat_intel_snapshot: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(32), default="SUBMITTED", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class IncidentEvidence(Base):
    """Phase 8: Metadata for uploaded evidence stored in object storage."""

    __tablename__ = "incident_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("cybercrime_incidents.incident_id", ondelete="CASCADE"), index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(64))
    storage_object_key: Mapped[str] = mapped_column(String(255), unique=True)
    content_type: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    sha256_digest: Mapped[str] = mapped_column(String(64))
    metadata_summary: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class IncidentDossier(Base):
    """Phase 8: Generated 1930 / Bank Nodal PDF dossier metadata."""

    __tablename__ = "incident_dossiers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    dossier_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("cybercrime_incidents.incident_id", ondelete="CASCADE"), index=True
    )
    document_type: Mapped[str] = mapped_column(String(64), index=True)
    filename: Mapped[str] = mapped_column(String(255), unique=True)
    sha256_digest: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class IncidentStatusHistory(Base):
    """Phase 8: Immutable audit trail of incident status transitions."""

    __tablename__ = "incident_status_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("cybercrime_incidents.incident_id", ondelete="CASCADE"), index=True
    )
    previous_status: Mapped[str] = mapped_column(String(32))
    new_status: Mapped[str] = mapped_column(String(32))
    changed_by: Mapped[str] = mapped_column(String(128))
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class BrandRegistry(Base):
    """Curated brand and utility registry imported from ML/reference datasets."""

    __tablename__ = "brand_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    brand_key: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    official_name: Mapped[str] = mapped_column(String(255))
    category: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(128), default="top_10k_brands_seed")
    is_verified_source: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class MerchantRegistry(Base):
    """Merchant VPA reference registry with explicit source_verified provenance."""

    __tablename__ = "merchant_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    vpa: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    brand_key: Mapped[str] = mapped_column(String(128), index=True)
    payee_name: Mapped[str] = mapped_column(String(255))
    mcc: Mapped[str | None] = mapped_column(String(8), nullable=True)
    category: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(128), default="official_merchant_vpas")
    source_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class MlModelRegistry(Base):
    """Registry of ML model artifacts and metadata."""

    __tablename__ = "ml_model_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    model_name: Mapped[str] = mapped_column(String(128))
    model_version: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    artifact_path: Mapped[str] = mapped_column(String(255))
    n_features: Mapped[int] = mapped_column(Integer)
    feature_names: Mapped[List[str]] = mapped_column(JSON, default=list)
    metrics: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class DatasetImportHistory(Base):
    """Audit and resume-state tracking for batch dataset imports."""

    __tablename__ = "dataset_import_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    import_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    dataset_name: Mapped[str] = mapped_column(String(128), index=True)
    dataset_type: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(128))
    total_rows: Mapped[int] = mapped_column(Integer, default=0)
    imported_rows: Mapped[int] = mapped_column(Integer, default=0)
    rejected_rows: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_rows: Mapped[int] = mapped_column(Integer, default=0)
    conflicting_rows: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(32), default="RUNNING", index=True)
    last_processed_row: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DeviceRecord(Base):
    """Phase 11: Registered user devices without invasive raw fingerprints."""

    __tablename__ = "device_records"
    __table_args__ = (
        UniqueConstraint("user_id", "device_id", name="uq_user_device"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    device_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    device_type: Mapped[str] = mapped_column(String(32), default="unknown")
    browser_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    operating_system: Mapped[str | None] = mapped_column(String(64), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class SimChangeRecord(Base):
    """Phase 11: Verified SIM-change timestamps from trusted providers."""

    __tablename__ = "sim_change_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    last_verified_sim_change_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    provider: Mapped[str] = mapped_column(String(64))
    verified: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class UserVpaHistory(Base):
    """Phase 11: Per-user sender/receiver VPA history for is_new_vpa intelligence."""

    __tablename__ = "user_vpa_history"
    __table_args__ = (
        UniqueConstraint("user_id", "vpa", "role", name="uq_user_vpa_role"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    vpa: Mapped[str] = mapped_column(String(255), index=True)
    role: Mapped[str] = mapped_column(String(16), index=True)  # SENDER or RECEIVER
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    tx_count: Mapped[int] = mapped_column(Integer, default=1)


class TransactionTelemetry(Base):
    """Phase 11: Collected 12-feature ML telemetry and provenance per transaction."""

    __tablename__ = "transaction_telemetry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    transaction_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[str] = mapped_column(String(128), index=True)
    device_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    sender_vpa: Mapped[str] = mapped_column(String(255), index=True)
    receiver_vpa: Mapped[str] = mapped_column(String(255), index=True)
    amount: Mapped[float] = mapped_column(Float)
    intent_source: Mapped[str] = mapped_column(String(64), default="unknown")
    transaction_timestamp: Mapped[str] = mapped_column(String(64))
    features_json: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    missing_features: Mapped[List[str]] = mapped_column(JSON, default=list)
    feature_provenance: Mapped[Dict[str, str]] = mapped_column(JSON, default=dict)
    ml_status: Mapped[str] = mapped_column(String(48))
    fraud_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    predicted_class: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
