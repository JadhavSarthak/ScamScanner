"""Foundation, failure-mode, and lifecycle tests for FastAPI, DB, Redis, and config."""

from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.main import create_app
from app.services.infrastructure.redis_service import RedisIntelligenceService


def test_invalid_analyze_requests_return_422(client: TestClient) -> None:
    # Missing both upi_uri and vpa
    resp = client.post("/api/v1/analyze", json={"amount": 500})
    assert resp.status_code == 422
    body = resp.json()
    assert body["error"] == "validation_error"
    assert isinstance(body["detail"], list)

    # Negative amount
    resp2 = client.post(
        "/api/v1/analyze",
        json={"vpa": "test@ybl", "amount": -100},
    )
    assert resp2.status_code == 422


def test_health_reports_degraded_on_db_and_redis_failure(client: TestClient) -> None:
    with (
        patch("app.api.health.check_db_health", return_value=(False, "unavailable")),
        patch.object(
            RedisIntelligenceService,
            "ping",
            return_value=(False, "unavailable (in-memory fallback active)"),
        ),
    ):
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "degraded"
        assert data["dependencies"]["database"]["healthy"] is False
        assert data["dependencies"]["database"]["detail"] == "unavailable"
        assert data["dependencies"]["redis"]["healthy"] is False


def test_redis_failure_and_reconnection() -> None:
    svc = RedisIntelligenceService(
        redis_url="redis://127.0.0.1:6399/0", socket_timeout=0.05
    )
    ok, detail = svc.ping()
    assert ok is False
    assert "unavailable" in detail

    # Simulate Redis coming back online on reconnect
    mock_client = MagicMock()
    mock_client.ping.return_value = True
    svc._client = mock_client
    ok_after, detail_after = svc.ping()
    assert ok_after is True
    assert detail_after == "connected"
    svc.close()


def test_unhandled_exception_returns_sanitized_500() -> None:
    app = create_app()

    @app.get("/_test_boom")
    def _boom() -> None:
        raise RuntimeError("sensitive internal connection string: postgres://user:pass@host/db")

    with TestClient(app, raise_server_exceptions=False) as tc:
        resp = tc.get("/_test_boom")
        assert resp.status_code == 500
        body = resp.json()
        assert body["error"] == "internal_server_error"
        assert "postgres://" not in str(body)
        assert "user:pass" not in str(body)


def test_lifespan_startup_and_shutdown() -> None:
    app = create_app()
    with TestClient(app) as tc:
        resp = tc.get("/health")
        assert resp.status_code == 200
        docs_resp = tc.get("/docs")
        assert docs_resp.status_code == 200
