"""Shared pytest fixtures for isolated DB and Redis-fallback testing."""

import os
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Ensure test environment uses isolated SQLite and offline Redis fallback
os.environ["DATABASE_URL"] = "sqlite:///./test_scamscanner.db"
os.environ["REDIS_URL"] = "redis://127.0.0.1:6399/0"
os.environ["REDIS_SOCKET_TIMEOUT"] = "0.05"
os.environ["REQUIRE_API_KEY"] = "false"
os.environ["GEMINI_ENABLED"] = "false"

from app.database.connection import Base, get_db  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    db_file = tmp_path / "test_suite.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(db_session: Session, tmp_path: Path) -> Generator[TestClient, None, None]:
    os.environ["PDF_OUTPUT_DIR"] = str(tmp_path / "pdfs")
    from app.core.config import get_settings
    from app.services.infrastructure import redis_service as redis_mod
    from app.services.velocity import transaction_velocity as vel_mod

    get_settings.cache_clear()
    redis_mod._redis_service = None
    vel_mod._velocity_service = None

    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client
