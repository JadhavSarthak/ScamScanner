"""ReportLab PDF generator for supporting 1930 incident dossiers."""

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import sanitize_text
from app.database.models import Report1930Dossier, ShapExplanation, TransactionRecord
from app.schemas.report import Report1930Create

_DISCLAIMER_TEXT = (
    "IMPORTANT NOTICE: This document is supporting incident documentation generated "
    "to assist the victim with cybercrime reporting. It is NOT an official I4C "
    "(Indian Cyber Crime Coordination Centre), Law Enforcement, or bank-issued complaint."
)


def _get_pdf_dir() -> Path:
    settings = get_settings()
    out_dir = Path(settings.PDF_OUTPUT_DIR)
    if not out_dir.is_absolute():
        out_dir = Path(__file__).resolve().parents[3] / settings.PDF_OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


def generate_1930_dossier(db: Session, payload: Report1930Create) -> Report1930Dossier:
    """Create a structured supporting 1930 PDF packet and persist metadata.

    Only includes actual recorded risk indicators and SHAP attributions if a
    matching tx_id exists; never invents forensic evidence or SHAP results.
    """
    dossier_number = (
        f"1930-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    )
    pdf_filename = f"{dossier_number}.pdf"
    pdf_path = _get_pdf_dir() / pdf_filename

    risk_score: Optional[float] = None
    risk_indicators: List[str] = [
        sanitize_text(item, 200) for item in payload.risk_indicators if item.strip()
    ]
    shap_summary: List[Dict[str, Any]] = []

    if payload.tx_id:
        tx_row = (
            db.query(TransactionRecord)
            .filter(TransactionRecord.tx_id == payload.tx_id)
            .first()
        )
        if tx_row is not None:
            risk_score = tx_row.risk_score
            for flag in tx_row.firewall_flags or []:
                if flag not in risk_indicators:
                    risk_indicators.append(flag)

        shap_row = (
            db.query(ShapExplanation)
            .filter(ShapExplanation.tx_id == payload.tx_id)
            .first()
        )
        if shap_row is not None:
            shap_summary = list(shap_row.top_features or [])

    evidence_refs = [
        sanitize_text(ref, 300) for ref in payload.evidence_references if ref.strip()
    ]

    _render_pdf(
        pdf_path=pdf_path,
        dossier_number=dossier_number,
        payload=payload,
        risk_score=risk_score,
        risk_indicators=risk_indicators,
        evidence_refs=evidence_refs,
        shap_summary=shap_summary,
    )

    record = Report1930Dossier(
        dossier_number=dossier_number,
        incident_description=sanitize_text(payload.incident_description, 2000),
        victim_name=sanitize_text(payload.victim_name, 255) if payload.victim_name else None,
        victim_phone=sanitize_text(payload.victim_phone, 32) if payload.victim_phone else None,
        victim_email=sanitize_text(payload.victim_email, 255) if payload.victim_email else None,
        bank_name=sanitize_text(payload.bank_name, 128) if payload.bank_name else None,
        utr=sanitize_text(payload.utr, 32),
        receiver_vpa=payload.receiver_vpa.strip().lower(),
        amount=payload.amount,
        incident_timestamp=sanitize_text(payload.incident_timestamp, 64),
        scam_category=sanitize_text(payload.scam_category, 64),
        risk_score=risk_score,
        risk_indicators=risk_indicators,
        evidence_references=evidence_refs,
        shap_summary=shap_summary,
        pdf_filename=pdf_filename,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def get_dossier_by_id(db: Session, report_id: int) -> Optional[Report1930Dossier]:
    """Fetch a 1930 dossier record by integer ID."""
    return db.query(Report1930Dossier).filter(Report1930Dossier.id == report_id).first()


def get_dossier_pdf_path(pdf_filename: str) -> Path:
    """Resolve and safely validate path inside the PDF output directory."""
    safe_name = Path(pdf_filename).name
    return _get_pdf_dir() / safe_name


def _render_pdf(
    pdf_path: Path,
    dossier_number: str,
    payload: Report1930Create,
    risk_score: Optional[float],
    risk_indicators: List[str],
    evidence_refs: List[str],
    shap_summary: List[Dict[str, Any]],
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
        "DossierTitle",
        parent=styles["Heading1"],
        fontSize=14,
        textColor=colors.HexColor("#991B1B"),
        spaceAfter=6,
    )
    disclaimer_style = ParagraphStyle(
        "DisclaimerStyle",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#7F1D1D"),
        backColor=colors.HexColor("#FEF2F2"),
        borderPadding=6,
        spaceAfter=8,
    )
    section_style = ParagraphStyle(
        "SectionHeader",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#1E293B"),
        spaceBefore=10,
        spaceAfter=4,
    )

    elements: List[Any] = [
        Paragraph("SUPPORTING 1930 CYBERCRIME INCIDENT DOSSIER", title_style),
        Paragraph(_DISCLAIMER_TEXT, disclaimer_style),
        Paragraph(
            f"<b>Dossier Reference:</b> {dossier_number} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Generated (UTC):</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
            styles["Normal"],
        ),
        Spacer(1, 6),
        Paragraph("1. Incident Summary", section_style),
        Paragraph(sanitize_text(payload.incident_description, 2000), styles["Normal"]),
        Spacer(1, 6),
        Paragraph("2. Transaction Details & Reported Suspicious VPA", section_style),
    ]

    tx_table_data = [
        ["UTR / Transaction Reference", sanitize_text(payload.utr, 32)],
        ["Reported Suspicious VPA", payload.receiver_vpa.strip().lower()],
        ["Transaction Amount (INR)", f"INR {payload.amount:,.2f}"],
        ["Transaction Timestamp", sanitize_text(payload.incident_timestamp, 64)],
        ["Suspected Category", sanitize_text(payload.scam_category, 64)],
        ["Issuing Bank", sanitize_text(payload.bank_name, 128) if payload.bank_name else "Not Provided"],
        ["Complainant Name", sanitize_text(payload.victim_name, 255) if payload.victim_name else "Not Provided"],
    ]
    tx_table = Table(tx_table_data, colWidths=[60 * mm, 110 * mm])
    tx_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))
    elements.append(tx_table)

    elements.append(Paragraph("3. Available Risk Indicators", section_style))
    if risk_indicators or risk_score is not None:
        if risk_score is not None:
            elements.append(Paragraph(f"<b>Recorded Risk Score:</b> {risk_score:.4f}", styles["Normal"]))
        if risk_indicators:
            for ind in risk_indicators:
                elements.append(Paragraph(f"&bull; {ind}", styles["Normal"]))
    else:
        elements.append(Paragraph("No automated risk indicators recorded for this incident.", styles["Normal"]))

    if shap_summary:
        elements.append(Spacer(1, 4))
        shap_rows = [["Recorded Feature", "Observed Value", "SHAP Contribution"]]
        for item in shap_summary:
            shap_rows.append([
                str(item.get("label", item.get("feature", ""))),
                str(item.get("value", "")),
                f"{float(item.get('shap_value', 0.0)):+.4f}",
            ])
        shap_table = Table(shap_rows, colWidths=[85 * mm, 40 * mm, 45 * mm])
        shap_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        elements.append(shap_table)

    elements.append(Paragraph("4. Evidence References", section_style))
    if evidence_refs:
        for ref in evidence_refs:
            elements.append(Paragraph(f"&bull; {ref}", styles["Normal"]))
    else:
        elements.append(Paragraph("No additional evidence references provided.", styles["Normal"]))

    elements.append(Paragraph("5. Reporting Instructions", section_style))
    instructions = [
        "1. Immediately call the National Cybercrime Helpline at <b>1930</b> and provide your 12-digit UTR.",
        "2. File a formal complaint on the National Cybercrime Reporting Portal: <b>https://cybercrime.gov.in</b>.",
        "3. Contact your issuing bank's fraud helpline / Nodal Officer with this UTR and transaction timestamp to request a dispute/lien review.",
        "4. Preserve original SMS alerts, bank statements, chat logs, and QR screenshots as primary evidence.",
    ]
    for line in instructions:
        elements.append(Paragraph(line, styles["Normal"]))

    doc.build(elements)
