"""Supporting 1930 Incident Dossier endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import verify_api_key
from app.database.connection import get_db
from app.schemas.report import Report1930Create, Report1930Response
from app.services.incidents.pdf_service import (
    generate_1930_dossier,
    get_dossier_by_id,
    get_dossier_pdf_path,
)

router = APIRouter(prefix="/reports/1930", tags=["1930 Incident Dossier"])


def _to_response(record) -> Report1930Response:
    settings = get_settings()
    return Report1930Response(
        id=record.id,
        dossier_number=record.dossier_number,
        incident_description=record.incident_description,
        utr=record.utr,
        receiver_vpa=record.receiver_vpa,
        amount=record.amount,
        incident_timestamp=record.incident_timestamp,
        scam_category=record.scam_category,
        risk_score=record.risk_score,
        risk_indicators=record.risk_indicators or [],
        evidence_references=record.evidence_references or [],
        shap_summary=record.shap_summary or [],
        pdf_filename=record.pdf_filename,
        download_url=f"{settings.API_V1_PREFIX}/reports/1930/{record.id}/pdf",
        created_at=record.created_at,
    )


@router.post(
    "",
    response_model=Report1930Response,
    status_code=status.HTTP_201_CREATED,
    summary="Generate supporting 1930 incident dossier PDF",
    dependencies=[Depends(verify_api_key)],
)
def create_1930_report(
    payload: Report1930Create,
    db: Session = Depends(get_db),
) -> Report1930Response:
    """Generate a structured supporting 1930 PDF dossier."""
    record = generate_1930_dossier(db, payload)
    return _to_response(record)


@router.get(
    "/{report_id}",
    response_model=Report1930Response,
    summary="Retrieve 1930 incident dossier metadata by ID",
    dependencies=[Depends(verify_api_key)],
)
def get_1930_report(
    report_id: int,
    db: Session = Depends(get_db),
) -> Report1930Response:
    """Return metadata for a generated supporting 1930 dossier."""
    record = get_dossier_by_id(db, report_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"1930 dossier {report_id} not found.",
        )
    return _to_response(record)


@router.get(
    "/{report_id}/pdf",
    summary="Download generated supporting 1930 PDF dossier",
    dependencies=[Depends(verify_api_key)],
)
def download_1930_pdf(
    report_id: int,
    db: Session = Depends(get_db),
) -> FileResponse:
    """Serve the generated PDF dossier for the given report ID."""
    record = get_dossier_by_id(db, report_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"1930 dossier {report_id} not found.",
        )
    pdf_path = get_dossier_pdf_path(record.pdf_filename)
    if not pdf_path.exists() or not pdf_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dossier PDF '{record.pdf_filename}' not found on disk.",
        )
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=pdf_path.name,
    )
