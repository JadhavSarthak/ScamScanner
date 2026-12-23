"""SQLAlchemy database engine, connection pooling, session factory, and health helpers."""

from typing import Generator, Tuple

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def _normalize_database_url(database_url: str) -> str:
    """Ensure standard postgresql:// or postgres:// URLs use the installed psycopg2 driver."""
    if database_url.startswith("postgres://"):
        return "postgresql+psycopg2://" + database_url[len("postgres://") :]
    if database_url.startswith("postgresql://"):
        return "postgresql+psycopg2://" + database_url[len("postgresql://") :]
    return database_url


def _create_db_engine(database_url: str) -> Engine:
    settings = get_settings()
    normalized_url = _normalize_database_url(database_url)
    connect_args = {}
    kwargs: dict = {"pool_pre_ping": True}
    if normalized_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        kwargs.pop("pool_pre_ping", None)
    else:
        kwargs["pool_size"] = settings.DB_POOL_SIZE
        kwargs["max_overflow"] = settings.DB_MAX_OVERFLOW
        if (
            ("supabase.co" in normalized_url or "supabase.com" in normalized_url)
            and "sslmode=" not in normalized_url
        ):
            connect_args["sslmode"] = "require"
    return create_engine(normalized_url, connect_args=connect_args, **kwargs)


_settings = get_settings()
engine: Engine = _create_db_engine(_settings.DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> bool:
    """Create database tables if the database is reachable.

    Returns True on success, False if the database is unavailable so the
    application can still start in degraded mode.
    """
    try:
        from app.database import models  # noqa: F401

        Base.metadata.create_all(bind=engine)
        logger.info("Database tables initialized successfully")
        return True
    except Exception as exc:
        logger.warning("Database initialization skipped (degraded mode): %s", exc)
        return False


def dispose_db() -> None:
    """Dispose SQLAlchemy connection pool on shutdown."""
    try:
        engine.dispose()
        logger.info("Database connection pool disposed")
    except Exception as exc:
        logger.warning("Error disposing database pool: %s", exc)


def check_db_health() -> Tuple[bool, str]:
    """Probe database connectivity with a lightweight SELECT 1."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as exc:
        logger.warning("Database health check failed: %s", exc)
        return False, "unavailable"
