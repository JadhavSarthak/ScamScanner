"""Comprehensive tests for Phase 8: 1930 Cybercrime Reporting & Bank Nodal Dossiers."""

import os
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.models import IncidentStatusHistory
from app.schemas.incidents import IncidentCreate
from app.services.incidents.incident_service import create_incident
from app.services.infrastructure.redis_service import RedisIntelligenceService


def _sample_incident_payload() -> dict:
    return {
        "victim_name": "Ananya Verma",
        "victim_contact": "+919876543210",
        "amount": 18500.0,
        "sender_vpa": "ananya@okicici",
        "receiver_vpa": "scamdesk@ybl",
        "transaction_id": "TXN_INC_001",
        "utr": "432198765432",
        "transaction_timestamp": "2026-12-22T18:30:00+05:30",
        "bank_name": "ICICI Bank",
        "scam_category": "FAKE_KYC",
        "incident_description": "Fraudster impersonated bank KYC team and tricked victim into UPI transfer.",
        "evidence_references": ["sms_debit_alert.txt"],
    }


def test_valid_incident_submission_and_retrieval(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "victim_ananya"},
        json=_sample_incident_payload(),
    )
    assert resp.status_code == 201
    data = resp.json()
    inc_id = data["incident_id"]
    assert inc_id.startswith("INC-")
    assert data["status"] == "SUBMITTED"
    assert data["utr"] == "432198765432"

    get_resp = client.get(
        f"/api/v1/incidents/{inc_id}",
        headers={"X-User-Id": "victim_ananya"},
    )
    assert get_resp.status_code == 200
    assert get_resp.json()["incident_id"] == inc_id


def test_invalid_utr_and_missing_required_fields(client: TestClient) -> None:
    bad_utr = _sample_incident_payload()
    bad_utr["utr"] = "12345"  # must be 12 digits
    r1 = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "victim_1"},
        json=bad_utr,
    )
    assert r1.status_code == 422

    missing = {"victim_name": "Test User"}
    r2 = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "victim_1"},
        json=missing,
    )
    assert r2.status_code == 422


def test_unauthorized_incident_access_and_cross_user_isolation(
    client: TestClient, tmp_path: Path
) -> None:
    os.environ["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "evidence")
    get_settings.cache_clear()

    # Unauthenticated request rejected with 401
    unauth = client.post("/api/v1/incidents", json=_sample_incident_payload())
    assert unauth.status_code == 401

    # Alice creates incident and generates PDF
    created = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "alice"},
        json=_sample_incident_payload(),
    ).json()
    inc_id = created["incident_id"]

    dos = client.post(
        f"/api/v1/incidents/{inc_id}/generate-dossier",
        headers={"X-User-Id": "alice"},
        json={"document_type": "CYBERCRIME_1930_DOSSIER"},
    ).json()
    dl_url = dos["download_url"]

    # Bob cannot read Alice's incident or download her PDF -> 403 Forbidden
    bob_get = client.get(f"/api/v1/incidents/{inc_id}", headers={"X-User-Id": "bob"})
    assert bob_get.status_code == 403

    bob_dl = client.get(dl_url, headers={"X-User-Id": "bob"})
    assert bob_dl.status_code == 403


def test_incident_pagination(client: TestClient) -> None:
    for i in range(3):
        payload = _sample_incident_payload()
        payload["utr"] = f"43219876543{i}"
        client.post(
            "/api/v1/incidents",
            headers={"X-User-Id": "pag_user"},
            json=payload,
        )

    p1 = client.get(
        "/api/v1/incidents?page=1&page_size=2",
        headers={"X-User-Id": "pag_user"},
    )
    assert p1.status_code == 200
    b1 = p1.json()
    assert b1["total"] == 3
    assert len(b1["items"]) == 2

    p2 = client.get(
        "/api/v1/incidents?page=2&page_size=2",
        headers={"X-User-Id": "pag_user"},
    )
    assert p2.status_code == 200
    assert len(p2.json()["items"]) == 1


def test_pdf_generation_formats_duplicate_guard_and_content(
    client: TestClient,
) -> None:
    inc_id = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "pdf_user"},
        json=_sample_incident_payload(),
    ).json()["incident_id"]

    # 1. Generate 1930 Dossier
    d1 = client.post(
        f"/api/v1/incidents/{inc_id}/generate-dossier",
        headers={"X-User-Id": "pdf_user"},
        json={"document_type": "CYBERCRIME_1930_DOSSIER"},
    )
    assert d1.status_code == 201
    d1_body = d1.json()
    assert "not an official government-issued" in d1_body["disclaimer"].lower()
    assert "\\" not in d1_body["filename"] and "/" not in d1_body["filename"]

    pdf1 = client.get(d1_body["download_url"], headers={"X-User-Id": "pdf_user"})
    assert pdf1.status_code == 200
    assert pdf1.headers["content-type"] == "application/pdf"
    assert pdf1.content.startswith(b"%PDF")
    assert len(pdf1.content) > 1000

    # 2. Duplicate dossier generation blocked with 409
    dup = client.post(
        f"/api/v1/incidents/{inc_id}/generate-dossier",
        headers={"X-User-Id": "pdf_user"},
        json={"document_type": "CYBERCRIME_1930_DOSSIER"},
    )
    assert dup.status_code == 409

    # 3. Generate Bank Nodal Officer Letter
    d2 = client.post(
        f"/api/v1/incidents/{inc_id}/generate-dossier",
        headers={"X-User-Id": "pdf_user"},
        json={"document_type": "BANK_NODAL_LETTER"},
    )
    assert d2.status_code == 201
    pdf2 = client.get(d2.json()["download_url"], headers={"X-User-Id": "pdf_user"})
    assert pdf2.status_code == 200
    assert pdf2.content.startswith(b"%PDF")


def test_evidence_upload_validation(client: TestClient, tmp_path: Path) -> None:
    os.environ["EVIDENCE_STORAGE_DIR"] = str(tmp_path / "evidence_store")
    get_settings.cache_clear()

    inc_id = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "ev_user"},
        json=_sample_incident_payload(),
    ).json()["incident_id"]

    # Valid PNG upload (with path-traversal filename ignored)
    ok = client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        headers={"X-User-Id": "ev_user"},
        data={"evidence_type": "TRANSACTION_SCREENSHOT"},
        files={"file": ("../../evil.png", b"\x89PNG\r\n\x1a\nfake_png_bytes", "image/png")},
    )
    assert ok.status_code == 201
    assert "evil" not in ok.json()["object_key"]
    assert ok.json()["object_key"].endswith(".png")

    # Invalid MIME type rejected
    bad = client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        headers={"X-User-Id": "ev_user"},
        data={"evidence_type": "BANK_DEBIT_SMS"},
        files={"file": ("malware.exe", b"MZ...", "application/x-msdownload")},
    )
    assert bad.status_code == 422


def test_status_transitions_and_audit_history(
    client: TestClient, db_session: Session
) -> None:
    inc_id = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "status_user"},
        json=_sample_incident_payload(),
    ).json()["incident_id"]

    r1 = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers={"X-User-Id": "status_user"},
        json={"status": "REPORTED_TO_1930", "notes": "Dialed 1930 and logged ref."},
    )
    assert r1.status_code == 200
    assert r1.json()["status"] == "REPORTED_TO_1930"

    r2 = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers={"X-User-Id": "status_user"},
        json={"status": "CLOSED"},
    )
    assert r2.status_code == 200

    # Cannot transition out of CLOSED
    bad = client.patch(
        f"/api/v1/incidents/{inc_id}/status",
        headers={"X-User-Id": "status_user"},
        json={"status": "UNDER_REVIEW"},
    )
    assert bad.status_code == 409

    history = (
        db_session.query(IncidentStatusHistory)
        .filter(IncidentStatusHistory.incident_id == inc_id)
        .all()
    )
    assert len(history) == 3


def test_redis_and_supabase_unavailable_and_api_key_auth(
    client: TestClient, db_session: Session, monkeypatch
) -> None:
    offline_redis = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    payload = IncidentCreate(**_sample_incident_payload())
    outcome, inc = create_incident(db_session, payload, "resilient_user", offline_redis)
    assert outcome == "ok"
    assert inc is not None

    # Supabase unavailable raises/fails cleanly on commit without hanging
    broken_db = MagicMock()
    broken_db.query.side_effect = RuntimeError("Supabase down")
    broken_db.commit.side_effect = RuntimeError("Supabase down")
    try:
        create_incident(broken_db, payload, "resilient_user", offline_redis)
    except RuntimeError:
        pass

    # API key enforcement when REQUIRE_API_KEY=true
    monkeypatch.setenv("REQUIRE_API_KEY", "true")
    monkeypatch.setenv("API_KEY", "phase8-secret-key")
    get_settings.cache_clear()
    try:
        unauth = client.get("/api/v1/incidents", headers={"X-User-Id": "someone"})
        assert unauth.status_code == 401

        auth = client.get(
            "/api/v1/incidents",
            headers={"X-API-Key": "phase8-secret-key"},
        )
        assert auth.status_code == 200
    finally:
        monkeypatch.delenv("REQUIRE_API_KEY", raising=False)
        monkeypatch.delenv("API_KEY", raising=False)
        get_settings.cache_clear()
