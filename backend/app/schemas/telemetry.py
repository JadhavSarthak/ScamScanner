"""Pydantic schemas for Phase 11: ML Feature Collection & Device Intelligence."""

import math
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")


class DeviceRegisterRequest(BaseModel):
    """Register or heartbeat a user's device without invasive fingerprinting."""

    device_id: Optional[str] = Field(
        default=None,
        min_length=4,
        max_length=128,
        description="Optional client-provided identifier (hashed server-side); auto-generated if omitted.",
    )
    device_type: str = Field(default="mobile", min_length=2, max_length=32)
    browser_name: Optional[str] = Field(default=None, max_length=64)
    operating_system: Optional[str] = Field(default=None, max_length=64)


class DeviceResponse(BaseModel):
    """Registered device metadata."""

    device_id: str
    user_id: str
    device_type: str
    browser_name: Optional[str] = None
    operating_system: Optional[str] = None
    first_seen_at: datetime
    last_seen_at: datetime
    is_active: bool
    is_new_device: bool = False
    device_changed_since_last_session: bool = False

    model_config = {"from_attributes": True}


class DeviceListResponse(BaseModel):
    devices: List[DeviceResponse]
    count: int


class SimChangeTelemetryRequest(BaseModel):
    """Verified SIM-change event from a trusted provider."""

    user_id: str = Field(..., min_length=2, max_length=128)
    sim_changed_at: datetime
    provider: str = Field(..., min_length=2, max_length=64)
    verified: bool = True


class SimChangeResponse(BaseModel):
    user_id: str
    last_verified_sim_change_at: datetime
    provider: str
    sim_changed_24h: bool


class TransactionTelemetryRequest(BaseModel):
    """Transaction telemetry payload for 12-feature ML collection."""

    transaction_id: str = Field(..., min_length=3, max_length=64)
    sender_vpa: str = Field(..., min_length=5, max_length=255)
    receiver_vpa: str = Field(..., min_length=5, max_length=255)
    amount: float = Field(..., gt=0.0)
    device_id: Optional[str] = Field(default=None, max_length=128)
    intent_source: str = Field(default="unknown", max_length=64)
    intent_type: str = Field(default="PAY", max_length=16)
    transaction_timestamp: datetime

    @field_validator("sender_vpa", "receiver_vpa")
    @classmethod
    def validate_vpa(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _UPI_VPA_RE.match(cleaned):
            raise ValueError("Invalid UPI VPA format.")
        return cleaned

    @field_validator("amount")
    @classmethod
    def validate_amount(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0:
            raise ValueError("Amount must be positive and finite.")
        return round(float(value), 2)


class FeatureVectorResponse(BaseModel):
    """Collected 12-feature ML vector, provenance, and ONNX inference result."""

    transaction_id: str
    user_id: str
    feature_order: List[str]
    features: Dict[str, Optional[float]]
    missing_features: List[str] = Field(default_factory=list)
    feature_provenance: Dict[str, str] = Field(default_factory=dict)
    ml_status: str
    model_version: str
    fraud_probability: Optional[float] = None
    predicted_class: Optional[int] = None
    inference_ms: Optional[float] = None
    device_transaction_count: int = 0
    created_at: datetime
