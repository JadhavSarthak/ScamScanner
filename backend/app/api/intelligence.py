"""Threat intelligence showcase endpoints: VPA checks, stats, Async SHAP & Mule-Hopping graph."""

import time
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.security import verify_api_key
from app.database.connection import get_db
from app.schemas.analyze import SimulateMuleRequest, SimulateMuleResponse
from app.schemas.forum import IntelligenceCheckResponse, IntelligenceStatsResponse
from app.services.infrastructure.redis_service import get_redis_service
from app.services.intelligence.reputation_service import (
    get_intelligence_check,
    get_intelligence_stats,
    get_shap_record,
    list_recent_shap_records,
)

router = APIRouter(prefix="/intelligence", tags=["Threat Intelligence"])


@router.get(
    "/check/{vpa}",
    response_model=IntelligenceCheckResponse,
    summary="Privacy-safe VPA threat intelligence check",
)
def check_vpa_intelligence(
    vpa: str,
    db: Session = Depends(get_db),
) -> IntelligenceCheckResponse:
    """Return VPA reputation, report count, verification status, category, and indicators without PII."""
    return get_intelligence_check(db, vpa, get_redis_service())


@router.get(
    "/stats",
    response_model=IntelligenceStatsResponse,
    summary="Aggregated threat intelligence statistics",
)
def intelligence_stats(
    db: Session = Depends(get_db),
) -> IntelligenceStatsResponse:
    """Return PII-free aggregated transaction and scam report statistics."""
    return get_intelligence_stats(db, get_redis_service())


@router.get(
    "/shap/{tx_id}",
    summary="Get async SHAP explanation for a transaction",
)
def get_shap_by_tx(tx_id: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    """Return persisted or cached SHAP feature attributions for a given tx_id."""
    record = get_shap_record(db, tx_id, get_redis_service())
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"SHAP explanation for {tx_id} not found.",
        )
    return record


@router.get(
    "/shap",
    summary="List recent SHAP explanations for the Threat Showcase",
)
def list_recent_shap(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    """Return latest async SHAP audit records."""
    return list_recent_shap_records(db, limit=limit)


@router.get(
    "/mule-graph",
    summary="Get recent money-mule hopping graph edges",
)
def get_mule_graph() -> Dict[str, Any]:
    """Return recent Redis sliding-window mule graph edges."""
    edges = get_redis_service().get_recent_mule_graph()
    return {"edges": edges, "count": len(edges)}


@router.post(
    "/simulate-mule",
    response_model=SimulateMuleResponse,
    summary="Simulate a rapid multi-hop money-mule attack in Redis",
    dependencies=[Depends(verify_api_key)],
)
def simulate_mule_attack(payload: SimulateMuleRequest) -> SimulateMuleResponse:
    """Fire rapid outbound hops in Redis to demonstrate advisory containment."""
    redis_service = get_redis_service()
    now = time.time()
    redis_service.record_inbound(payload.source_vpa, payload.amount, now_ts=now - 5.0)

    velocity = None
    split_amount = round(payload.amount / max(1, len(payload.target_vpas)), 2)
    for idx, target in enumerate(payload.target_vpas):
        velocity = redis_service.record_and_get_velocity(
            sender_vpa=payload.source_vpa,
            receiver_vpa=target,
            amount=payload.amount if idx == 0 else split_amount,
            now_ts=now + idx * 0.1,
        )

    frozen = [
        target for target in payload.target_vpas if redis_service.is_vpa_frozen(target)
    ]
    return SimulateMuleResponse(
        source_vpa=payload.source_vpa.lower(),
        hops_recorded=len(payload.target_vpas),
        velocity=velocity,
        downstream_frozen_vpas=frozen,
        graph_edges=redis_service.get_recent_mule_graph(),
    )
