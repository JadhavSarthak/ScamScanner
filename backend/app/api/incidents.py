"""Phase 8 API endpoints: 1930 Cybercrime Reporting & Bank Nodal Officer Dossiers."""

import hmac
from dataclasses import dataclass
from typing import Optional

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import bearer_scheme
from app.database.connection import get_db
from app.schemas.incidents import (
    DossierGenerateRequest,
    DossierMetadataResponse,
    DossierType,
    EvidenceType,
    EvidenceUploadResponse,
    IncidentCreate,
    IncidentResponse,
    IncidentStatusUpdate,
    PaginatedIncidentsResponse,
)
from app.services.incidents.incident_pdf_service import (
    generate_incident_dossier,
    get_dossier_for_download,
)
from app.services.incidents.incident_service import (
    attach_evidence_file,
    create_incident,
    get_incident_for_caller,
    list_incidents_for_caller,
    update_incident_status,
)
from app.services.infrastructure.redis_service import get_redis_service

router = APIRouter(prefix="/incidents", tags=["1930 Incidents & Dossiers"])


@dataclass
class CallerContext:
    caller_id: str
    is_admin: bool


def _require_authenticated_caller(
    x_api_key: Optional[str] = Header(default=None),
    x_user_id: Optional[str] = Header(default=None),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> CallerContext:
    """Enforce JWT/API-key auth; never allow X-User-Id spoofing in production."""
    settings = get_settings()
    valid_api_key = bool(
        settings.API_KEY
        and x_api_key
        and hmac.compare_digest(x_api_key, settings.API_KEY)
    )

    # 1. Prefer verified Bearer JWT if provided
    if credentials and credentials.credentials and settings.SECRET_KEY:
        try:
            decoded = jwt.decode(
                credentials.credentials,
                settings.SECRET_KEY,
                algorithms=[settings.ALGORITHM],
            )
            sub = decoded.get("sub")
            if sub and isinstance(sub, str):
                return CallerContext(caller_id=sub, is_admin=valid_api_key)
        except JWTError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired JWT token.",
            )

    if settings.REQUIRE_API_KEY and not valid_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid X-API-Key or Bearer JWT is required.",
        )

    if valid_api_key:
        return CallerContext(
            caller_id=(x_user_id.strip() if x_user_id and x_user_id.strip() else "admin"),
            is_admin=True,
        )

    # Never allow unauthenticated X-User-Id header in production
    if settings.ENVIRONMENT.lower() == "production":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer JWT or valid X-API-Key is required in production.",
        )

    if not x_user_id or not x_user_id.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required (provide Bearer JWT, X-API-Key, or dev X-User-Id).",
        )
    return CallerContext(caller_id=x_user_id.strip(), is_admin=False)


def _handle_access_error(outcome: str) -> None:
    if outcome == "not_found":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident or dossier not found.",
        )
    if outcome == "forbidden":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you do not own this incident.",
        )


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a cybercrime incident",
)
def register_incident(
    payload: IncidentCreate,
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Register a cybercrime incident with UTR validation and threat-intel snapshot."""
    outcome, incident = create_incident(
        db=db,
        payload=payload,
        owner_id=caller.caller_id,
        redis_service=get_redis_service(),
    )
    if outcome == "rate_limited":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Incident submission rate limit exceeded.",
        )
    if outcome in ("invalid_receiver_vpa", "invalid_sender_vpa") or incident is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Validation error: {outcome}",
        )
    return IncidentResponse.model_validate(incident)


@router.get(
    "/{incident_id}",
    response_model=IncidentResponse,
    summary="Retrieve incident details",
)
def get_incident(
    incident_id: str,
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Retrieve a cybercrime incident by ID (owner or admin only)."""
    outcome, incident = get_incident_for_caller(
        db, incident_id, caller.caller_id, caller.is_admin
    )
    _handle_access_error(outcome)
    return IncidentResponse.model_validate(incident)


@router.get(
    "",
    response_model=PaginatedIncidentsResponse,
    summary="Retrieve paginated incident history",
)
def list_incidents(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> PaginatedIncidentsResponse:
    """Return paginated incident history scoped to the authenticated caller."""
    items, total = list_incidents_for_caller(
        db, caller.caller_id, caller.is_admin, page=page, page_size=page_size
    )
    return PaginatedIncidentsResponse(
        items=[IncidentResponse.model_validate(i) for i in items],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.patch(
    "/{incident_id}/status",
    response_model=IncidentResponse,
    summary="Update incident status with audit history",
)
def patch_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> IncidentResponse:
    """Transition incident status and record an immutable audit entry."""
    outcome, incident = update_incident_status(
        db, incident_id, payload, caller.caller_id, caller.is_admin, get_redis_service()
    )
    _handle_access_error(outcome)
    if outcome == "invalid_transition" or incident is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Invalid incident status transition.",
        )
    return IncidentResponse.model_validate(incident)


@router.post(
    "/{incident_id}/evidence",
    response_model=EvidenceUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload supporting evidence file to secure object storage",
)
async def upload_incident_evidence(
    incident_id: str,
    evidence_type: EvidenceType = Form(...),
    file: UploadFile = File(...),
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> EvidenceUploadResponse:
    """Validate file type/size, store in object storage, and save metadata."""
    content = await file.read()
    outcome, record = attach_evidence_file(
        db=db,
        incident_id=incident_id,
        evidence_type=evidence_type,
        content_type=file.content_type or "application/octet-stream",
        file_bytes=content,
        caller_id=caller.caller_id,
        is_admin=caller.is_admin,
    )
    _handle_access_error(outcome)
    if outcome in ("invalid_file_type", "invalid_file_size") or record is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Evidence upload rejected: {outcome}",
        )
    return EvidenceUploadResponse(
        id=record.id,
        incident_id=record.incident_id,
        evidence_type=EvidenceType(record.evidence_type),
        object_key=record.storage_object_key,
        content_type=record.content_type,
        size_bytes=record.size_bytes,
        sha256_digest=record.sha256_digest,
        created_at=record.created_at,
    )


@router.post(
    "/{incident_id}/generate-dossier",
    response_model=DossierMetadataResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate 1930 Cybercrime Dossier or Bank Nodal Officer Letter PDF",
)
def generate_dossier_endpoint(
    incident_id: str,
    payload: DossierGenerateRequest,
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> DossierMetadataResponse:
    """Generate a victim-prepared supporting PDF dossier (prevents duplicates)."""
    settings = get_settings()
    outcome, record = generate_incident_dossier(
        db=db,
        incident_id=incident_id,
        document_type=payload.document_type,
        caller_id=caller.caller_id,
        is_admin=caller.is_admin,
        force_regenerate=payload.force_regenerate,
        redis_service=get_redis_service(),
    )
    _handle_access_error(outcome)
    if outcome == "duplicate_dossier" or record is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Dossier of this type already exists for this incident (set force_regenerate=true to regenerate).",
        )
    return DossierMetadataResponse(
        dossier_id=record.dossier_id,
        incident_id=record.incident_id,
        document_type=DossierType(record.document_type),
        filename=record.filename,
        download_url=f"{settings.API_V1_PREFIX}/incidents/{record.incident_id}/dossiers/{record.dossier_id}/download",
        sha256_digest=record.sha256_digest,
        created_at=record.created_at,
    )


@router.get(
    "/{incident_id}/dossiers/{dossier_id}/download",
    summary="Download generated incident dossier PDF (authorized owner/admin only)",
)
def download_dossier_endpoint(
    incident_id: str,
    dossier_id: str,
    caller: CallerContext = Depends(_require_authenticated_caller),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Serve the generated PDF dossier after verifying ownership."""
    outcome, pdf_path, filename = get_dossier_for_download(
        db, incident_id, dossier_id, caller.caller_id, caller.is_admin
    )
    _handle_access_error(outcome)
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=filename,
    )
