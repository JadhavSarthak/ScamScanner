"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import Annotated, List

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    """Central application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "UPI Fraud Shield API"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"
    DEFAULT_TIMEZONE: str = "Asia/Kolkata"

    # CORS
    FRONTEND_URL: str | None = None
    CORS_ALLOW_CHROME_EXTENSIONS: bool = True
    CORS_ORIGINS: Annotated[List[str], NoDecode] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # Security (loaded from environment variables; never hardcoded)
    API_KEY: str | None = None
    MODERATOR_API_KEY: str | None = None
    REQUIRE_API_KEY: bool = False
    SECRET_KEY: str | None = None
    ALGORITHM: str = "HS256"

    # Database (set PostgreSQL DATABASE_URL in .env for production)
    DATABASE_URL: str = "sqlite:///./scamscanner.db"
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_SOCKET_TIMEOUT: float = 0.5
    REDIS_MAX_CONNECTIONS: int = 20
    REDIS_VELOCITY_WINDOW_SEC: int = 60
    REDIS_VELOCITY_5M_WINDOW_SEC: int = 300
    REDIS_VELOCITY_TTL_SEC: int = 600
    REDIS_REPUTATION_CACHE_TTL_SEC: int = 300
    REDIS_THREAT_TTL_SEC: int = 86400

    # ML & AI
    ONNX_MODEL_PATH: str = "ml/models/onnx/upi_fraud_model.onnx"
    ONNX_METADATA_PATH: str = "ml/models/model_metadata.json"
    LGBM_MODEL_PATH: str = "ml/models/lightgbm/upi_fraud_model.lgb"
    ML_MODEL_VERSION: str = "upi_fraud_lightgbm_onnx"
    ML_DECISION_THRESHOLD: float = 0.50
    SHAP_ENABLED: bool = True
    GEMINI_API_KEY: str | None = None
    GEMINI_MODEL: str = "gemini-3.5-flash-lite"
    GEMINI_ENABLED: bool = True
    GEMINI_TIMEOUT_SEC: float = 10.0
    GEMINI_CACHE_TTL_SEC: int = 21600
    GEMINI_RATE_LIMIT_PER_MIN: int = 15

    # Risk thresholds
    RISK_LOW_THRESHOLD: float = 0.40
    RISK_HIGH_THRESHOLD: float = 0.75
    FIREWALL_LOW_THRESHOLD: float = 0.25
    FIREWALL_MEDIUM_THRESHOLD: float = 0.50
    FIREWALL_CRITICAL_THRESHOLD: float = 0.80
    BRAND_DATASET_PATH: str = "app/data/brand_impersonation_dataset.json"
    BRAND_SIMILARITY_THRESHOLD: float = 82.0
    BRAND_HIGH_SIMILARITY_THRESHOLD: float = 92.0
    FORUM_AUTO_BLACKLIST_VOTES: int = 3
    FORUM_RATE_LIMIT_PER_MIN: int = 20

    # Storage & Limits
    PDF_OUTPUT_DIR: str = "generated_dossiers"
    EVIDENCE_STORAGE_DIR: str = "evidence_object_storage"
    MAX_EVIDENCE_SIZE_BYTES: int = 5 * 1024 * 1024
    MAX_REQUEST_BODY_BYTES: int = 6 * 1024 * 1024
    INCIDENT_CACHE_TTL_SEC: int = 300

    def get_effective_cors_origins(self) -> List[str]:
        """Return explicit CORS origins including FRONTEND_URL when configured."""
        origins = list(self.CORS_ORIGINS)
        if self.FRONTEND_URL:
            frontend = self.FRONTEND_URL.strip().rstrip("/")
            if frontend and frontend not in origins:
                origins.append(frontend)
        return origins

    def validate_production_security(self) -> List[str]:
        """Return list of security configuration errors when ENVIRONMENT=production."""
        if self.ENVIRONMENT.lower() != "production":
            return []
        errors: List[str] = []
        if self.DEBUG:
            errors.append("DEBUG must be false in production.")
        if not self.REQUIRE_API_KEY:
            errors.append("REQUIRE_API_KEY must be true in production.")
        if not self.API_KEY or len(self.API_KEY) < 16:
            errors.append("API_KEY must be at least 16 characters in production.")
        if not self.MODERATOR_API_KEY or len(self.MODERATOR_API_KEY) < 16:
            errors.append("MODERATOR_API_KEY must be at least 16 characters in production.")
        if not self.SECRET_KEY or len(self.SECRET_KEY) < 32:
            errors.append("SECRET_KEY must be at least 32 characters in production.")
        if self.DATABASE_URL.startswith("sqlite"):
            errors.append("SQLite DATABASE_URL is not permitted in production.")
        if any("*" in origin for origin in self.CORS_ORIGINS):
            errors.append("Wildcard CORS_ORIGINS are not permitted in production.")
        return errors

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> List[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        if isinstance(value, list):
            return [str(origin).strip() for origin in value if str(origin).strip()]
        return ["*"]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
