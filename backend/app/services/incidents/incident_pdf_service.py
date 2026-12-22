"""Phase 8: ReportLab PDF generator for 1930 Cybercrime Dossiers & Bank Nodal Letters."""

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Tuple

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import sanitize_text
from app.database.models import (
    CybercrimeIncident,
    IncidentDossier,
    IncidentEvidence,
    IncidentStatusHistory,
)
from app.schemas.incidents import DossierType, IncidentStatus
from app.services.incidents.incident_service import _invalidate_incident_cache, get_incident_for_caller
from app.services.infrastructure.redis_service import RedisIntelligenceService

_VICTIM_DISCLAIMER = (
    "DISCLAIMER: This is a VICTIM-PREPARED SUPPORTING DOCUMENT generated to assist "
    "with reporting. It is NOT an official government-issued document, I4C complaint "
    "receipt, or confirmed bank lien / freeze order."
)


def _get_dossier_dir() -> Path:
    settings = get_settings()
    out_dir = Path(settings.PDF_OUTPUT_DIR)
    if not out_dir.is_absolute():
        out_dir = Path(__file__).resolve().parents[3] / settings.PDF_OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def resolve_safe_dossier_path(filename: str) -> Path:
    """Prevent path traversal by enforcing basename resolution inside PDF_OUTPUT_DIR."""
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError("Invalid dossier filename.")
    safe_name = Path(filename).name
    if not safe_name or safe_name != filename:
        raise ValueError("Invalid dossier filename.")
    return _get_dossier_dir() / safe_name


def generate_incident_dossier(
    db: Session,
    incident_id: str,
    document_type: DossierType,
    caller_id: str,
    is_admin: bool,
    force_regenerate: bool,
    redis_service: RedisIntelligenceService,
) -> Tuple[str, Optional[IncidentDossier]]:
    """Generate a 1930 Cybercrime Dossier or Bank Nodal Officer Letter PDF."""
    outcome, incident = get_incident_for_caller(db, incident_id, caller_id, is_admin)
    if outcome != "ok" or incident is None:
        return outcome, None

    existing = (
        db.query(IncidentDossier)
        .filter(
            IncidentDossier.incident_id == incident.incident_id,
            IncidentDossier.document_type == document_type.value,
        )
        .first()
    )
    if existing is not None and not force_regenerate:
        return "duplicate_dossier", None

    dossier_id = f"DOS-{uuid.uuid4().hex[:10].upper()}"
    filename = f"{incident.incident_id}_{document_type.value}_{uuid.uuid4().hex[:8]}.pdf"
    pdf_path = resolve_safe_dossier_path(filename)

    evidence_rows = (
        db.query(IncidentEvidence)
        .filter(IncidentEvidence.incident_id == incident.incident_id)
        .all()
    )
    history_rows = (
        db.query(IncidentStatusHistory)
        .filter(IncidentStatusHistory.incident_id == incident.incident_id)
        .order_by(IncidentStatusHistory.created_at.asc())
        .all()
    )

    _render_dossier_pdf(
        pdf_path=pdf_path,
        dossier_id=dossier_id,
        document_type=document_type,
        incident=incident,
        evidence_rows=evidence_rows,
        history_rows=history_rows,
    )

    digest = hashlib.sha256(pdf_path.read_bytes()).hexdigest()
    record = IncidentDossier(
        dossier_id=dossier_id,
        incident_id=incident.incident_id,
        document_type=document_type.value,
        filename=filename,
        sha256_digest=digest,
        created_by=sanitize_text(caller_id, 128),
    )
    db.add(record)

    if incident.status in (IncidentStatus.SUBMITTED.value, IncidentStatus.UNDER_REVIEW.value):
        prev_status = incident.status
        incident.status = IncidentStatus.DOSSIER_GENERATED.value
        db.add(
            IncidentStatusHistory(
                incident_id=incident.incident_id,
                previous_status=prev_status,
                new_status=IncidentStatus.DOSSIER_GENERATED.value,
                changed_by=sanitize_text(caller_id, 128),
                notes=f"Generated {document_type.value} ({dossier_id}).",
            )
        )

    db.commit()
    db.refresh(record)
    _invalidate_incident_cache(redis_service, incident.incident_id)
    return "ok", record


def get_dossier_for_download(
    db: Session,
    incident_id: str,
    dossier_id: str,
    caller_id: str,
    is_admin: bool,
) -> Tuple[str, Optional[Path], Optional[str]]:
    """Verify incident ownership and return safe PDF path for download."""
    outcome, incident = get_incident_for_caller(db, incident_id, caller_id, is_admin)
    if outcome != "ok" or incident is None:
        return outcome, None, None

    dossier = (
        db.query(IncidentDossier)
        .filter(
            IncidentDossier.incident_id == incident.incident_id,
            IncidentDossier.dossier_id == dossier_id,
        )
        .first()
    )
    if dossier is None:
        return "not_found", None, None

    pdf_path = resolve_safe_dossier_path(dossier.filename)
    if not pdf_path.exists():
        return "not_found", None, None
    return "ok", pdf_path, dossier.filename


def _render_dossier_pdf(
    pdf_path: Path,
    dossier_id: str,
    document_type: DossierType,
    incident: CybercrimeIncident,
    evidence_rows: List[IncidentEvidence],
    history_rows: List[IncidentStatusHistory],
) -> None:
    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "Phase8Title",
        parent=styles["Heading1"],
        fontSize=14,
        textColor=colors.HexColor("#991B1B"),
        spaceAfter=6,
    )
    disclaimer_style = ParagraphStyle(
        "Phase8Disclaimer",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#7F1D1D"),
        backColor=colors.HexColor("#FEF2F2"),
        borderPadding=6,
        spaceAfter=8,
    )
    section_style = ParagraphStyle(
        "Phase8Section",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=10,
        spaceAfter=4,
    )

    heading = (
        "VICTIM-PREPARED 1930 CYBERCRIME REPORTING DOSSIER"
        if document_type == DossierType.CYBERCRIME_1930_DOSSIER
        else "VICTIM-PREPARED BANK NODAL OFFICER COMPLAINT LETTER"
    )

    elements: List[Any] = [
        Paragraph(heading, title_style),
        Paragraph(_VICTIM_DISCLAIMER, disclaimer_style),
        Paragraph(
            f"<b>Incident ID:</b> {incident.incident_id} &nbsp;|&nbsp; "
            f"<b>Dossier ID:</b> {dossier_id} &nbsp;|&nbsp; "
            f"<b>Generated (UTC):</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"],
        ),
        Spacer(1, 6),
    ]

    if document_type == DossierType.BANK_NODAL_LETTER:
        elements.append(
            Paragraph(
                f"To,<br/>The Nodal Officer / Grievance Redressal Desk,<br/>"
                f"<b>{incident.bank_name}</b><br/><br/>"
                f"Subject: Request for investigation and appropriate review of unauthorized/fraudulent "
                f"UPI transaction (UTR: <b>{incident.utr}</b>, Amount: <b>INR {incident.amount:,.2f}</b>).",
                styles["Normal"],
            )
        )
        elements.append(Spacer(1, 6))

    elements.append(Paragraph("1. Victim & Transaction Details", section_style))
    tx_data = [
        ["Victim Name", incident.victim_name],
        ["Victim Contact", incident.victim_contact],
        ["12-Digit UTR / RRN", incident.utr],
        ["Transaction ID", incident.transaction_id or "Not Provided"],
        ["Transaction Amount", f"INR {incident.amount:,.2f}"],
        ["Transaction Timestamp", incident.transaction_timestamp],
        ["Receiver VPA (Suspect)", incident.receiver_vpa],
        ["Sender VPA", incident.sender_vpa or "Not Provided"],
        ["Issuing Bank", incident.bank_name],
        ["Scam Category", incident.scam_category],
    ]
    tx_table = Table(tx_data, colWidths=[58 * mm, 112 * mm])
    tx_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    elements.append(tx_table)

    elements.append(Paragraph("2. Incident Description", section_style))
    elements.append(Paragraph(incident.incident_description, styles["Normal"]))

    elements.append(Paragraph("3. Available Threat Intelligence Findings", section_style))
    snap = incident.threat_intel_snapshot or {}
    elements.append(
        Paragraph(
            f"Redis Blacklisted: {snap.get('redis_blacklisted', False)} | "
            f"Authoritative Threat Record: {snap.get('supabase_threat_verified', False)} | "
            f"Recorded Tx Risk Tier: {snap.get('recorded_tx_risk_tier') or 'N/A'}",
            styles["Normal"],
        )
    )

    elements.append(Paragraph("4. Evidence References", section_style))
    if incident.evidence_references or evidence_rows:
        for ref in incident.evidence_references:
            elements.append(Paragraph(f"&bull; Reference: {ref}", styles["Normal"]))
        for ev in evidence_rows:
            elements.append(
                Paragraph(
                    f"&bull; Uploaded {ev.evidence_type} ({ev.content_type}, {ev.size_bytes} bytes, SHA-256: {ev.sha256_digest[:16]}...)",
                    styles["Normal"],
                )
            )
    else:
        elements.append(Paragraph("No supporting evidence references attached.", styles["Normal"]))

    elements.append(Paragraph("5. Timeline of Events", section_style))
    for h in history_rows:
        elements.append(
            Paragraph(
                f"&bull; {h.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}: "
                f"{h.previous_status} &rarr; {h.new_status} ({h.notes or 'status updated'})",
                styles["Normal"],
            )
        )

    elements.append(Paragraph("6. Reporting Instructions", section_style))
    elements.append(
        Paragraph(
            "1. Call <b>1930</b> (National Cybercrime Helpline) immediately with your 12-digit UTR.<br/>"
            "2. Submit your complaint on <b>https://cybercrime.gov.in</b>.<br/>"
            "3. Share this supporting document and UTR with your bank's Nodal Officer to request formal investigation.",
            styles["Normal"],
        )
    )

    doc.build(elements)
