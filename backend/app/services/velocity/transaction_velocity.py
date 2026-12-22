"""Phase 3: Redis-backed Transaction Velocity Tracking service (reusing existing pool)."""

import json
import threading
import time
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.transaction_velocity import (
    TransactionDirection,
    TransactionEventRequest,
    TransactionRecordResponse,
    VelocityFeatures,
)
from app.services.infrastructure.redis_service import RedisIntelligenceService, get_redis_service

logger = get_logger(__name__)


class TransactionVelocityService:
    """Tracks 60s and 5m sliding-window velocity features using the shared Redis pool."""

    def __init__(self, redis_service: Optional[RedisIntelligenceService] = None):
        self._redis = redis_service or get_redis_service()
        self._lock = threading.Lock()
        # Thread-safe in-memory fallback when Redis is unavailable
        self._mem_dedup: Dict[str, float] = {}
        self._mem_out: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self._mem_in: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self._mem_receivers: Dict[str, List[Tuple[float, str]]] = defaultdict(list)

    def _acquire_dedup(self, tx_id: str, ttl_sec: int) -> bool:
        """Return True if transaction_id is new, False if duplicate."""
        client = self._redis._client
        if client is not None:
            try:
                was_set = client.set(f"velocity:dedup:{tx_id}", "1", nx=True, ex=ttl_sec)
                return bool(was_set)
            except Exception as exc:
                logger.warning("Redis dedup failed, using fallback: %s", exc)

        now = time.time()
        with self._lock:
            expired = [k for k, exp in self._mem_dedup.items() if exp <= now]
            for k in expired:
                del self._mem_dedup[k]
            if tx_id in self._mem_dedup:
                return False
            self._mem_dedup[tx_id] = now + ttl_sec
            return True

    def record_transaction(
        self,
        event: TransactionEventRequest,
    ) -> TransactionRecordResponse:
        """Record an INBOUND or OUTBOUND transaction event atomically."""
        settings = get_settings()
        ts = event.event_timestamp if event.event_timestamp is not None else time.time()
        ttl_sec = settings.REDIS_VELOCITY_TTL_SEC
        win_5m = settings.REDIS_VELOCITY_5M_WINDOW_SEC
        win_60s = settings.REDIS_VELOCITY_WINDOW_SEC
        cutoff_5m = ts - win_5m
        cutoff_60s = ts - win_60s

        # Target VPA whose behavioral profile is being tracked
        vpa = (
            event.receiver_vpa
            if event.direction == TransactionDirection.INBOUND
            else event.sender_vpa
        )

        if not self._acquire_dedup(event.transaction_id, ttl_sec):
            features = self.get_velocity_features(vpa, now_ts=ts)
            return TransactionRecordResponse(
                recorded=False,
                duplicate_ignored=True,
                transaction_id=event.transaction_id,
                vpa=vpa,
                direction=event.direction,
                velocity_features=features,
            )

        if event.direction == TransactionDirection.OUTBOUND:
            member = f"{event.transaction_id}|{event.receiver_vpa}|{event.amount:.2f}"
            client = self._redis._client
            recorded_in_redis = False
            if client is not None:
                try:
                    out_key = f"velocity:out:{vpa}"
                    rec_key = f"velocity:receivers:{vpa}"
                    pipe = client.pipeline(transaction=True)
                    pipe.zadd(out_key, {member: ts})
                    pipe.zremrangebyscore(out_key, "-inf", cutoff_5m)
                    pipe.expire(out_key, ttl_sec)
                    pipe.zadd(rec_key, {event.receiver_vpa: ts})
                    pipe.zremrangebyscore(rec_key, "-inf", cutoff_60s)
                    pipe.expire(rec_key, ttl_sec)
                    pipe.execute()
                    recorded_in_redis = True
                except Exception as exc:
                    logger.warning("Redis outbound velocity record failed: %s", exc)

            if not recorded_in_redis:
                with self._lock:
                    out_list = self._mem_out[vpa]
                    out_list.append((ts, member))
                    out_list[:] = [(t, m) for t, m in out_list if t >= cutoff_5m]

                    rec_list = [
                        (t, r)
                        for t, r in self._mem_receivers[vpa]
                        if t >= cutoff_60s and r != event.receiver_vpa
                    ]
                    rec_list.append((ts, event.receiver_vpa))
                    self._mem_receivers[vpa] = rec_list
        else:
            member = f"{event.transaction_id}|{event.sender_vpa}|{event.amount:.2f}"
            client = self._redis._client
            recorded_in_redis = False
            if client is not None:
                try:
                    in_key = f"velocity:in:{vpa}"
                    pipe = client.pipeline(transaction=True)
                    pipe.zadd(in_key, {member: ts})
                    pipe.zremrangebyscore(in_key, "-inf", cutoff_5m)
                    pipe.expire(in_key, ttl_sec)
                    pipe.execute()
                    recorded_in_redis = True
                except Exception as exc:
                    logger.warning("Redis inbound velocity record failed: %s", exc)

            if not recorded_in_redis:
                with self._lock:
                    in_list = self._mem_in[vpa]
                    in_list.append((ts, member))
                    in_list[:] = [(t, m) for t, m in in_list if t >= cutoff_5m]

        features = self.get_velocity_features(vpa, now_ts=ts)
        return TransactionRecordResponse(
            recorded=True,
            duplicate_ignored=False,
            transaction_id=event.transaction_id,
            vpa=vpa,
            direction=event.direction,
            velocity_features=features,
        )

    def get_velocity_features(
        self,
        vpa: str,
        now_ts: Optional[float] = None,
    ) -> VelocityFeatures:
        """Extract 60s and 5m sliding-window behavioral features for a VPA."""
        settings = get_settings()
        vpa_norm = vpa.strip().lower()
        ts = now_ts if now_ts is not None else time.time()
        cutoff_60s = ts - settings.REDIS_VELOCITY_WINDOW_SEC
        cutoff_5m = ts - settings.REDIS_VELOCITY_5M_WINDOW_SEC

        out_entries: List[Tuple[str, float]] = []
        in_entries: List[Tuple[str, float]] = []
        unique_receivers_60s = 0
        redis_ok = False

        client = self._redis._client
        if client is not None:
            try:
                out_key = f"velocity:out:{vpa_norm}"
                in_key = f"velocity:in:{vpa_norm}"
                rec_key = f"velocity:receivers:{vpa_norm}"
                pipe = client.pipeline(transaction=True)
                pipe.zremrangebyscore(out_key, "-inf", cutoff_5m)
                pipe.zrange(out_key, 0, -1, withscores=True)
                pipe.zremrangebyscore(in_key, "-inf", cutoff_5m)
                pipe.zrange(in_key, 0, -1, withscores=True)
                pipe.zremrangebyscore(rec_key, "-inf", cutoff_60s)
                pipe.zcard(rec_key)
                results = pipe.execute()
                out_entries = [(m, float(s)) for m, s in results[1]]
                in_entries = [(m, float(s)) for m, s in results[3]]
                unique_receivers_60s = int(results[5])
                redis_ok = True
            except Exception as exc:
                logger.warning("Redis feature extraction failed, using fallback: %s", exc)

        if not redis_ok:
            with self._lock:
                self._mem_out[vpa_norm] = [
                    (t, m) for t, m in self._mem_out[vpa_norm] if t >= cutoff_5m
                ]
                self._mem_in[vpa_norm] = [
                    (t, m) for t, m in self._mem_in[vpa_norm] if t >= cutoff_5m
                ]
                self._mem_receivers[vpa_norm] = [
                    (t, r) for t, r in self._mem_receivers[vpa_norm] if t >= cutoff_60s
                ]
                out_entries = [(m, t) for t, m in self._mem_out[vpa_norm]]
                in_entries = [(m, t) for t, m in self._mem_in[vpa_norm]]
                unique_receivers_60s = len({r for _, r in self._mem_receivers[vpa_norm]})

        txns_last_5m = len(out_entries)
        txns_last_60s = sum(1 for _, score in out_entries if score >= cutoff_60s)

        total_out_5m = 0.0
        pair_counts: Counter[Tuple[str, str]] = Counter()
        latest_out_ts: Optional[float] = None
        for member, score in out_entries:
            parts = member.split("|")
            if len(parts) == 3:
                _, recv_vpa, amt_str = parts
                amt = float(amt_str)
                total_out_5m += amt
                pair_counts[(recv_vpa, amt_str)] += 1
            if latest_out_ts is None or score > latest_out_ts:
                latest_out_ts = score

        avg_out_5m = round(total_out_5m / txns_last_5m, 2) if txns_last_5m > 0 else 0.0
        new_recv_freq = (
            round(unique_receivers_60s / txns_last_60s, 3) if txns_last_60s > 0 else 0.0
        )
        repeated_count = sum(c - 1 for c in pair_counts.values() if c > 1)

        inbound_count_5m = len(in_entries)
        total_in_5m = 0.0
        latest_in_ts: Optional[float] = None
        for member, score in in_entries:
            parts = member.split("|")
            if len(parts) == 3:
                total_in_5m += float(parts[2])
            if latest_in_ts is None or score > latest_in_ts:
                latest_in_ts = score

        delta_sec: Optional[float] = None
        if latest_in_ts is not None and latest_out_ts is not None and latest_out_ts >= latest_in_ts:
            delta_sec = round(latest_out_ts - latest_in_ts, 3)

        forwarding_ratio: Optional[float] = None
        if total_in_5m > 0 and total_out_5m > 0:
            forwarding_ratio = round(min(2.0, total_out_5m / total_in_5m), 3)

        features = VelocityFeatures(
            vpa=vpa_norm,
            txns_last_60s=txns_last_60s,
            txns_last_5m=txns_last_5m,
            unique_receivers_60s=unique_receivers_60s,
            total_outgoing_amount_5m=round(total_out_5m, 2),
            average_transaction_amount_5m=avg_out_5m,
            new_receiver_frequency=new_recv_freq,
            repeated_transaction_count_5m=repeated_count,
            inbound_count_5m=inbound_count_5m,
            total_inbound_amount_5m=round(total_in_5m, 2),
            inbound_to_outbound_delta_sec=delta_sec,
            amount_forwarding_ratio=forwarding_ratio,
            redis_available=redis_ok,
        )

        # Cache latest extracted feature snapshot at velocity:features:{vpa}
        if client is not None and redis_ok:
            try:
                client.set(
                    f"velocity:features:{vpa_norm}",
                    json.dumps(features.model_dump()),
                    ex=120,
                )
            except Exception:
                pass

        return features


_velocity_service: Optional[TransactionVelocityService] = None


def get_transaction_velocity_service() -> TransactionVelocityService:
    """Return singleton TransactionVelocityService sharing the existing Redis pool."""
    global _velocity_service
    if _velocity_service is None:
        _velocity_service = TransactionVelocityService()
    return _velocity_service
