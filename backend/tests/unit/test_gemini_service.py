"""Unit tests for Gemini AI Secondary VPA Intelligence Service."""

import json
from concurrent.futures import TimeoutError as FuturesTimeoutError
from unittest.mock import patch

import pytest
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.models import MerchantRegistry, VpaIntelligenceRecord
from app.schemas.gemini_intelligence import (
    GeminiAnalysisStatus,
    GeminiRiskAssessment,
    GeminiVpaIntelligenceResponse,
)
from app.services.gemini.gemini_service import (
    analyze_unknown_vpa,
    get_gemini_metrics,
    reset_gemini_metrics,
)
from app.services.infrastructure.redis_service import RedisIntelligenceService


def _offline_redis() -> RedisIntelligenceService:
    return RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )


@pytest.fixture(autouse=True)
def _enable_gemini_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GEMINI_ENABLED", "true")
    monkeypatch.setenv("GEMINI_API_KEY", "test-fake-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    get_settings.cache_clear()
    reset_gemini_metrics()
    yield
    get_settings.cache_clear()


def test_unknown_vpa_triggers_gemini_and_caches(db_session: Session) -> None:
    redis_svc = _offline_redis()
    mock_payload = json.dumps(
        {
            "risk_assessment": "SUSPICIOUS",
            "risk_score": 0.72,
            "brand_impersonation": True,
            "suspicious_patterns": ["refund_lure_keyword", "brand_prefix"],
            "explanation": "VPA uses brand-like prefix combined with refund lure keyword.",
            "confidence": "MEDIUM",
            "limitations": ["No bank registry access."],
        }
    )

    with patch("app.services.gemini.gemini_service._call_gemini_sdk", return_value=mock_payload) as mock_sdk:
        first = analyze_unknown_vpa(
            "paytm-refund-help@ybl",
            context={"intent_source": "whatsapp"},
            db=db_session,
            redis_service=redis_svc,
        )
        assert first.analysis_status == GeminiAnalysisStatus.COMPLETED
        assert first.risk_assessment == GeminiRiskAssessment.SUSPICIOUS
        assert first.risk_score == 0.72
        assert first.brand_impersonation is True
        assert first.ownership_verified is False
        assert first.account_exists_verified is False
        assert first.cache_hit is False
        assert mock_sdk.call_count == 1

        # Second call hits Redis/fallback cache and skips Gemini SDK
        second = analyze_unknown_vpa(
            "paytm-refund-help@ybl",
            db=db_session,
            redis_service=redis_svc,
        )
        assert second.analysis_status == GeminiAnalysisStatus.COMPLETED
        assert second.cache_hit is True
        assert mock_sdk.call_count == 1

    metrics = get_gemini_metrics()
    assert metrics["requests_total"] == 2
    assert metrics["cache_hits"] == 1
    assert metrics["cache_misses"] == 1


def test_existing_authoritative_vpa_skips_gemini(db_session: Session) -> None:
    redis_svc = _offline_redis()
    db_session.add(
        VpaIntelligenceRecord(
            vpa="verified.merchant@okicici",
            classification="VERIFIED_SOURCE_RECORD",
            source="npci_official_registry",
            source_verified=True,
        )
    )
    db_session.commit()

    with patch("app.services.gemini.gemini_service._call_gemini_sdk") as mock_sdk:
        res = analyze_unknown_vpa(
            "verified.merchant@okicici",
            db=db_session,
            redis_service=redis_svc,
        )
        assert res.analysis_status == GeminiAnalysisStatus.SKIPPED_KNOWN_VPA
        assert res.source == "DATABASE_FIRST"
        assert res.ownership_verified is False
        assert mock_sdk.call_count == 0


def test_merchant_registry_verified_skips_gemini(db_session: Session) -> None:
    redis_svc = _offline_redis()
    db_session.add(
        MerchantRegistry(
            vpa="swiggy.official@icici",
            brand_key="swiggy",
            payee_name="Swiggy",
            category="ecommerce",
            source="official_merchant_vpas",
            source_verified=True,
        )
    )
    db_session.commit()

    with patch("app.services.gemini.gemini_service._call_gemini_sdk") as mock_sdk:
        res = analyze_unknown_vpa(
            "swiggy.official@icici",
            db=db_session,
            redis_service=redis_svc,
        )
        assert res.analysis_status == GeminiAnalysisStatus.SKIPPED_KNOWN_VPA
        assert mock_sdk.call_count == 0


def test_synthetic_vpa_not_treated_as_verified(db_session: Session) -> None:
    redis_svc = _offline_redis()
    db_session.add(
        VpaIntelligenceRecord(
            vpa="synthetic.user@ybl",
            classification="UNKNOWN",
            source="synthetic_vpa_dataset",
            source_verified=False,
        )
    )
    db_session.commit()

    low_risk_json = json.dumps(
        {
            "risk_assessment": "LOW_RISK",
            "risk_score": 0.15,
            "brand_impersonation": False,
            "suspicious_patterns": [],
            "explanation": "No obvious phishing or impersonation tokens.",
            "confidence": "LOW",
            "limitations": [],
        }
    )

    with patch("app.services.gemini.gemini_service._call_gemini_sdk", return_value=low_risk_json):
        res = analyze_unknown_vpa(
            "synthetic.user@ybl",
            db=db_session,
            redis_service=redis_svc,
        )
        assert res.analysis_status == GeminiAnalysisStatus.COMPLETED
        assert res.database_lookup_summary is not None
        assert res.database_lookup_summary["reputation_source_verified"] is False
        assert res.database_lookup_summary["synthetic_unverified"] is True
        assert res.ownership_verified is False
        assert res.account_exists_verified is False


def test_invalid_model_json_is_rejected(db_session: Session) -> None:
    redis_svc = _offline_redis()
    with patch("app.services.gemini.gemini_service._call_gemini_sdk", return_value="{bad json"):
        res = analyze_unknown_vpa(
            "unknown123@okaxis",
            db=db_session,
            redis_service=redis_svc,
        )
        assert res.analysis_status == GeminiAnalysisStatus.INVALID_OUTPUT
        assert redis_svc.get_cached_gemini_vpa("unknown123@okaxis") is None


def test_gemini_timeout_gracefully_falls_back(db_session: Session) -> None:
    redis_svc = _offline_redis()
    with patch(
        "app.services.gemini.gemini_service._call_gemini_sdk",
        side_effect=FuturesTimeoutError("timed out"),
    ):
        res = analyze_unknown_vpa(
            "timeout.test@ybl",
            db=db_session,
            redis_service=redis_svc,
        )
        assert res.analysis_status == GeminiAnalysisStatus.TIMEOUT
        assert res.ownership_verified is False


def test_gemini_quota_exhaustion_gracefully_falls_back(db_session: Session) -> None:
    redis_svc = _offline_redis()
    with patch(
        "app.services.gemini.gemini_service._call_gemini_sdk",
        side_effect=RuntimeError("429 RESOURCE_EXHAUSTED: quota exceeded"),
    ):
        res = analyze_unknown_vpa(
            "quota.test@ybl",
            db=db_session,
            redis_service=redis_svc,
        )
        assert res.analysis_status == GeminiAnalysisStatus.QUOTA_EXHAUSTED
        metrics = get_gemini_metrics()
        assert metrics["failures_total"] == 1
        assert metrics["rate_limited_total"] == 1


def test_gemini_cannot_mark_ownership_verified() -> None:
    resp = GeminiVpaIntelligenceResponse(
        vpa="someone@ybl",
        analysis_status=GeminiAnalysisStatus.COMPLETED,
        risk_assessment=GeminiRiskAssessment.LOW_RISK,
        risk_score=0.1,
        explanation="Looks normal",
        ownership_verified=True,
        account_exists_verified=True,
    )
    assert resp.ownership_verified is False
    assert resp.account_exists_verified is False
