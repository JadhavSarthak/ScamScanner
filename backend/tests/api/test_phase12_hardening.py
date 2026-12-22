"""Phase 12: Production Security, Hardening & Regression Tests."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from jose import jwt

from app.core.config import Settings, get_settings
from app.services.incidents.incident_pdf_service import resolve_safe_dossier_path
from app.services.ml.shap_service import ShapBackgroundWorker, ShapJob


def test_expired_jwt_rejected_with_401(client: TestClient, monkeypatch) -> None:
    monkeypatch.setenv("SECRET_KEY", "phase12-jwt-secret-key-32chars-minimum")
    get_settings.cache_clear()
    try:
        expired_token = jwt.encode(
            {
                "sub": "alice",
                "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp()),
            },
            "phase12-jwt-secret-key-32chars-minimum",
            algorithm="HS256",
        )
        resp = client.get(
            "/api/v1/devices",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        assert resp.status_code == 401
    finally:
        monkeypatch.delenv("SECRET_KEY", raising=False)
        get_settings.cache_clear()


def test_production_blocks_x_user_id_header_spoofing(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("REQUIRE_API_KEY", "false")
    get_settings.cache_clear()
    try:
        resp = client.get("/api/v1/incidents", headers={"X-User-Id": "spoofed_user"})
        assert resp.status_code == 401
    finally:
        monkeypatch.delenv("ENVIRONMENT", raising=False)
        monkeypatch.delenv("REQUIRE_API_KEY", raising=False)
        get_settings.cache_clear()


def test_malicious_magic_bytes_upload_rejected(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("EVIDENCE_STORAGE_DIR", str(tmp_path / "ev_p12"))
    get_settings.cache_clear()
    inc_id = client.post(
        "/api/v1/incidents",
        headers={"X-User-Id": "magic_user"},
        json={
            "victim_name": "Test Victim",
            "victim_contact": "+919876543210",
            "amount": 1000.0,
            "receiver_vpa": "scam@ybl",
            "utr": "432198765432",
            "transaction_timestamp": "2026-12-22T12:00:00+05:30",
            "bank_name": "HDFC Bank",
            "scam_category": "PHISHING",
            "incident_description": "Testing magic-byte upload validation.",
        },
    ).json()["incident_id"]

    # Executable bytes disguised as image/png must be rejected
    bad = client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        headers={"X-User-Id": "magic_user"},
        data={"evidence_type": "TRANSACTION_SCREENSHOT"},
        files={"file": ("fake.png", b"MZ\x90\x00\x03\x00not_a_png", "image/png")},
    )
    assert bad.status_code == 422


def test_path_traversal_blocked_in_dossier_resolution() -> None:
    with pytest.raises(ValueError):
        resolve_safe_dossier_path("../../etc/passwd")
    with pytest.raises(ValueError):
        resolve_safe_dossier_path("..\\..\\Windows\\win.ini")


def test_oversized_request_rejected_and_security_headers_present(
    client: TestClient,
) -> None:
    # Security headers present on normal API response
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.headers.get("X-Content-Type-Options") == "nosniff"
    assert h.headers.get("X-Frame-Options") == "DENY"
    assert h.headers.get("Cache-Control") == "no-store"

    # Oversized Content-Length rejected with 413
    oversized = client.post(
        "/api/v1/parse-upi",
        headers={"Content-Length": str(10 * 1024 * 1024)},
        json={"upi_uri": "upi://pay?pa=shop@ybl&cu=INR"},
    )
    assert oversized.status_code == 413


def test_production_config_validation() -> None:
    weak_prod = Settings(
        ENVIRONMENT="production",
        DEBUG=True,
        REQUIRE_API_KEY=False,
        API_KEY="short",
        MODERATOR_API_KEY=None,
        SECRET_KEY="short",
        DATABASE_URL="sqlite:///./local.db",
        CORS_ORIGINS=["*"],
    )
    errors = weak_prod.validate_production_security()
    assert len(errors) == 7

    strong_prod = Settings(
        ENVIRONMENT="production",
        DEBUG=False,
        REQUIRE_API_KEY=True,
        API_KEY="a" * 24,
        MODERATOR_API_KEY="m" * 24,
        SECRET_KEY="s" * 40,
        DATABASE_URL="postgresql+psycopg2://user:pass@db.example.com:5432/prod",
        CORS_ORIGINS=["https://app.scamscanner.in"],
    )
    assert strong_prod.validate_production_security() == []


def test_shap_execution_failure_handled_gracefully() -> None:
    from app.services.ml.ml_service import DEFAULT_FEATURE_ORDER

    worker = ShapBackgroundWorker()
    worker._tree_explainer = MagicMock()
    worker._tree_explainer.shap_values.side_effect = RuntimeError("SHAP failure")
    full_features = {name: 0.0 for name in DEFAULT_FEATURE_ORDER}
    with pytest.raises(RuntimeError):
        worker.compute_top_three(full_features)
    # Worker loop catches exceptions so background thread never crashes
    worker.process_job = MagicMock(side_effect=RuntimeError("Worker failure"))  # type: ignore[method-assign]
    assert worker.enqueue(ShapJob(tx_id="TXN_FAIL_SAFE", features=full_features, prediction_score=0.5)) is True
    worker.wait_until_empty(timeout=1.0)
    worker.stop(timeout=1.0)
