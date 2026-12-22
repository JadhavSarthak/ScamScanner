"""Pydantic schemas for Phase 3: Transaction Velocity and Money-Mule Detection."""

import math
import re
from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator

_UPI_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}@[a-zA-Z0-9]{2,32}$")


class TransactionDirection(str, Enum):
    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"


class TransactionEventRequest(BaseModel):
    """Validated transaction event supplied by an authorized client."""

    transaction_id: str = Field(..., min_length=3, max_length=64)
    sender_vpa: str = Field(..., min_length=5, max_length=255)
    receiver_vpa: str = Field(..., min_length=5, max_length=255)
    amount: float = Field(..., gt=0.0)
    currency: str = Field(default="INR", min_length=3, max_length=3)
    direction: TransactionDirection
    event_timestamp: Optional[float] = Field(default=None, gt=0.0)
    source_identifier: str = Field(default="client_event", min_length=2, max_length=64)

    @field_validator("sender_vpa", "receiver_vpa")
    @classmethod
    def validate_vpa(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _UPI_VPA_RE.match(cleaned):
            raise ValueError("Invalid UPI VPA format.")
        return cleaned

    @field_validator("amount")
    @classmethod
    def validate_finite_amount(cls, value: float) -> float:
        if not math.isfinite(value) or value <= 0:
            raise ValueError("Amount must be a positive finite number.")
        return round(float(value), 2)

    @field_validator("currency")
    @classmethod
    def normalize_currency(cls, value: str) -> str:
        return value.strip().upper()


class VelocityFeatures(BaseModel):
    """Sliding-window behavioral velocity features for a VPA."""

    vpa: str
    txns_last_60s: int = 0
    txns_last_5m: int = 0
    unique_receivers_60s: int = 0
    total_outgoing_amount_5m: float = 0.0
    average_transaction_amount_5m: float = 0.0
    new_receiver_frequency: float = 0.0
    repeated_transaction_count_5m: int = 0
    inbound_count_5m: int = 0
    total_inbound_amount_5m: float = 0.0
    inbound_to_outbound_delta_sec: Optional[float] = None
    amount_forwarding_ratio: Optional[float] = None
    redis_available: bool = False


class TransactionRecordResponse(BaseModel):
    """Response returned after recording a transaction event."""

    recorded: bool
    duplicate_ignored: bool = False
    transaction_id: str
    vpa: str
    direction: TransactionDirection
    velocity_features: VelocityFeatures


class MuleRiskResult(BaseModel):
    """Explainable behavioral money-mule risk assessment."""

    vpa: str
    mule_risk_score: float = Field(ge=0.0, le=1.0)
    risk_classification: str
    triggered_indicators: List[str] = Field(default_factory=list)
    velocity_features: VelocityFeatures
    explanations: List[str] = Field(default_factory=list)
    is_confirmed_fraud: bool = False
