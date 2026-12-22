"""Redis Threat Intelligence, Sliding-Window Velocity & Mule-Hopping Graph Service."""

import json
import threading
import time
import uuid
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

import redis

from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.analyze import VelocityMetrics

logger = get_logger(__name__)


class RedisIntelligenceService:
    """Manages Redis VPA blacklists, reputation, 60s velocity, and txn/SHAP caches.

    Uses atomic Redis MULTI/EXEC pipelines for sliding-window operations and
    gracefully falls back to a thread-safe in-memory store if Redis is unreachable.
    """

    def __init__(
        self, redis_url: Optional[str] = None, socket_timeout: Optional[float] = None
    ):
        settings = get_settings()
        self._url = redis_url or settings.REDIS_URL
        self._timeout = socket_timeout or settings.REDIS_SOCKET_TIMEOUT
        self._window_sec = settings.REDIS_VELOCITY_WINDOW_SEC
        self._client: Optional[redis.Redis] = None
        self._redis_available = False
        self._lock = threading.Lock()

        # Thread-safe in-memory fallback stores when Redis is unavailable
        self._mem_blacklist: Dict[str, str] = {}
        self._mem_frozen: Dict[str, str] = {}
        self._mem_reputation: Dict[str, Tuple[Dict[str, Any], Optional[float]]] = {}
        self._mem_velocity_out: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self._mem_receivers: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
        self._mem_inbound: Dict[str, Tuple[float, float]] = {}
        self._mem_txn_risk: Dict[str, Dict[str, Any]] = {}
        self._mem_txn_shap: Dict[str, Dict[str, Any]] = {}
        self._mem_reputation_cache: Dict[str, Tuple[Dict[str, Any], float]] = {}
        self._mem_gemini_cache: Dict[str, Tuple[Dict[str, Any], float]] = {}
        self._mem_report_counts: Dict[str, int] = defaultdict(int)
        self._mem_report_meta: Dict[str, Dict[str, Any]] = {}
        self._mem_threat_vpas: Dict[str, Dict[str, Any]] = {}
        self._mem_threat_counts: Dict[str, int] = defaultdict(int)
        self._mem_threat_meta: Dict[str, Dict[str, Any]] = {}
        self._mem_threat_feed: List[Dict[str, Any]] = []
        self._mem_rate_limits: Dict[str, List[float]] = defaultdict(list)
        self._mem_edges: List[Dict[str, Any]] = []

        self._connect()

    def _connect(self) -> None:
        settings = get_settings()
        try:
            pool = redis.ConnectionPool.from_url(
                self._url,
                max_connections=settings.REDIS_MAX_CONNECTIONS,
                socket_timeout=self._timeout,
                socket_connect_timeout=self._timeout,
                decode_responses=True,
            )
            client = redis.Redis(connection_pool=pool)
            client.ping()
            self._pool = pool
            self._client = client
            self._redis_available = True
            logger.info("Connected to Redis")
        except Exception as exc:
            logger.warning("Redis unavailable, using in-memory fallback: %s", exc)
            self._pool = None
            self._client = None
            self._redis_available = False

    def close(self) -> None:
        """Close Redis connection pool cleanly on shutdown."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
        if getattr(self, "_pool", None) is not None:
            try:
                self._pool.disconnect()
                logger.info("Redis connection pool disconnected")
            except Exception:
                pass

    def ping(self) -> Tuple[bool, str]:
        """Check live Redis connectivity, attempting reconnect if needed."""
        if self._client is None:
            self._connect()
        if self._client is not None:
            try:
                self._client.ping()
                self._redis_available = True
                return True, "connected"
            except Exception as exc:
                logger.warning("Redis ping failed: %s", exc)
                self._redis_available = False
                return False, "unavailable (in-memory fallback active)"
        return False, "unavailable (in-memory fallback active)"

    # ------------------------------------------------------------------
    # Blacklist & Reputation (blacklist:vpa:{vpa}, reputation:vpa:{vpa})
    # ------------------------------------------------------------------

    def blacklist_vpa(self, vpa: str, reason: str = "confirmed_scam") -> bool:
        """Add a VPA to the global Redis blacklist and mark confirmed threat."""
        vpa_norm = vpa.strip().lower()
        with self._lock:
            self._mem_blacklist[vpa_norm] = reason
            self._mem_reputation[vpa_norm] = (
                {
                    "status": "confirmed_threat",
                    "reason": reason,
                    "updated_at": time.time(),
                },
                None,
            )
        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.set(f"blacklist:vpa:{vpa_norm}", reason)
                pipe.hset(
                    f"reputation:vpa:{vpa_norm}",
                    mapping={
                        "status": "confirmed_threat",
                        "reason": reason,
                        "updated_at": str(time.time()),
                    },
                )
                pipe.persist(f"reputation:vpa:{vpa_norm}")
                pipe.execute()
                return True
            except Exception as exc:
                logger.warning("Redis blacklist_vpa failed: %s", exc)
        return False

    def is_vpa_blacklisted(self, vpa: str) -> bool:
        """Check if a VPA is globally blacklisted."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                if self._client.exists(f"blacklist:vpa:{vpa_norm}"):
                    return True
            except Exception as exc:
                logger.warning("Redis is_vpa_blacklisted failed: %s", exc)
        with self._lock:
            return vpa_norm in self._mem_blacklist

    def set_temporary_reputation(
        self,
        vpa: str,
        status: str = "temporary_warning",
        reason: str = "unverified_report",
        ttl_sec: int = 3600,
    ) -> bool:
        """Set a temporary reputation indicator on reputation:vpa:{vpa} with TTL."""
        vpa_norm = vpa.strip().lower()
        expires_at = time.time() + ttl_sec
        payload = {
            "status": status,
            "reason": reason,
            "updated_at": time.time(),
        }
        with self._lock:
            self._mem_reputation[vpa_norm] = (payload, expires_at)
        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.hset(
                    f"reputation:vpa:{vpa_norm}",
                    mapping={k: str(v) for k, v in payload.items()},
                )
                pipe.expire(f"reputation:vpa:{vpa_norm}", ttl_sec)
                pipe.execute()
                return True
            except Exception as exc:
                logger.warning("Redis set_temporary_reputation failed: %s", exc)
        return False

    def get_reputation_indicator(self, vpa: str) -> Optional[Dict[str, Any]]:
        """Lookup reputation:vpa:{vpa} from Redis or fallback store."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                raw = self._client.hgetall(f"reputation:vpa:{vpa_norm}")
                if raw:
                    return dict(raw)
            except Exception as exc:
                logger.warning("Redis get_reputation_indicator failed: %s", exc)
        with self._lock:
            entry = self._mem_reputation.get(vpa_norm)
            if entry is None:
                return None
            data, expires_at = entry
            if expires_at is not None and time.time() > expires_at:
                del self._mem_reputation[vpa_norm]
                return None
            return dict(data)

    def freeze_vpa(self, vpa: str, reason: str = "mule_hopper") -> bool:
        """Freeze a downstream mule VPA in Redis."""
        vpa_norm = vpa.strip().lower()
        with self._lock:
            self._mem_frozen[vpa_norm] = reason
        if self._client is not None:
            try:
                self._client.set(f"freeze:vpa:{vpa_norm}", reason, ex=14400)
                return True
            except Exception as exc:
                logger.warning("Redis freeze_vpa failed: %s", exc)
        return False

    def is_vpa_frozen(self, vpa: str) -> bool:
        """Check if a VPA is currently frozen due to mule-hopping."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                if self._client.exists(f"freeze:vpa:{vpa_norm}"):
                    return True
            except Exception as exc:
                logger.warning("Redis is_vpa_frozen failed: %s", exc)
        with self._lock:
            return vpa_norm in self._mem_frozen

    # ------------------------------------------------------------------
    # Sliding 60s Velocity & Unique Receivers (velocity:out:{vpa}, receivers:{vpa})
    # ------------------------------------------------------------------

    def record_inbound(self, vpa: str, amount: float, now_ts: Optional[float] = None) -> None:
        """Record an inbound credit for passthrough delta calculation."""
        ts = now_ts or time.time()
        vpa_norm = vpa.strip().lower()
        with self._lock:
            self._mem_inbound[vpa_norm] = (ts, amount)
        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.hset(
                    f"mule:in:{vpa_norm}",
                    mapping={"ts": str(ts), "amount": str(amount)},
                )
                pipe.expire(f"mule:in:{vpa_norm}", self._window_sec * 5)
                pipe.execute()
            except Exception as exc:
                logger.warning("Redis record_inbound failed: %s", exc)

    def record_and_get_velocity(
        self,
        sender_vpa: Optional[str],
        receiver_vpa: str,
        amount: float = 0.0,
        now_ts: Optional[float] = None,
    ) -> VelocityMetrics:
        """Atomically record outbound hop in 60s sliding window and detect mule patterns."""
        ts = now_ts or time.time()
        cutoff = ts - self._window_sec
        receiver_norm = receiver_vpa.strip().lower()
        is_frozen = self.is_vpa_frozen(receiver_norm)

        if not sender_vpa:
            return VelocityMetrics(
                is_frozen=is_frozen,
                redis_available=self._redis_available,
            )

        sender_norm = sender_vpa.strip().lower()
        tx_member = f"{uuid.uuid4().hex[:8]}:{receiver_norm}"
        txns_last_60s = 0
        unique_receivers_60s = 0
        receivers_set: List[str] = []

        if self._client is not None:
            try:
                vel_key = f"velocity:out:{sender_norm}"
                rec_key = f"receivers:{sender_norm}"
                pipe = self._client.pipeline(transaction=True)
                # Velocity sorted set
                pipe.zadd(vel_key, {tx_member: ts})
                pipe.zremrangebyscore(vel_key, "-inf", cutoff)
                pipe.zcard(vel_key)
                pipe.expire(vel_key, self._window_sec * 2)
                # Unique receivers sorted set
                pipe.zadd(rec_key, {receiver_norm: ts})
                pipe.zremrangebyscore(rec_key, "-inf", cutoff)
                pipe.zrange(rec_key, 0, -1)
                pipe.expire(rec_key, self._window_sec * 2)
                results = pipe.execute()

                txns_last_60s = int(results[2])
                receivers_set = list(results[6])
                unique_receivers_60s = len(receivers_set)
                self._redis_available = True
            except Exception as exc:
                logger.warning("Redis velocity pipeline failed, using fallback: %s", exc)
                self._redis_available = False

        if not self._redis_available or txns_last_60s == 0:
            with self._lock:
                vel_list = self._mem_velocity_out[sender_norm]
                vel_list.append((ts, tx_member))
                vel_list[:] = [(t, m) for t, m in vel_list if t >= cutoff]
                txns_last_60s = len(vel_list)

                rec_list = self._mem_receivers[sender_norm]
                rec_list = [(t, r) for t, r in rec_list if t >= cutoff and r != receiver_norm]
                rec_list.append((ts, receiver_norm))
                self._mem_receivers[sender_norm] = rec_list
                receivers_set = [r for _, r in rec_list]
                unique_receivers_60s = len(receivers_set)

        passthrough_delta_sec: Optional[float] = None
        with self._lock:
            inbound = self._mem_inbound.get(sender_norm)
        if inbound is None and self._client is not None:
            try:
                raw_in = self._client.hgetall(f"mule:in:{sender_norm}")
                if raw_in and "ts" in raw_in and "amount" in raw_in:
                    inbound = (float(raw_in["ts"]), float(raw_in["amount"]))
            except Exception:
                inbound = None

        if inbound is not None:
            in_ts, in_amount = inbound
            if in_amount <= 0 or amount >= 0.8 * in_amount:
                passthrough_delta_sec = round(max(0.0, ts - in_ts), 2)

        is_mule_hopper = unique_receivers_60s >= 3 and (
            passthrough_delta_sec is None or passthrough_delta_sec < self._window_sec
        )

        if is_mule_hopper:
            for target in receivers_set:
                self.freeze_vpa(target, reason=f"mule_hop_from:{sender_norm}")
            is_frozen = self.is_vpa_frozen(receiver_norm)

        with self._lock:
            self._mem_edges.append({
                "source": sender_norm,
                "target": receiver_norm,
                "amount": amount,
                "timestamp": ts,
                "frozen": is_frozen or is_mule_hopper,
            })
            if len(self._mem_edges) > 100:
                self._mem_edges = self._mem_edges[-100:]

        return VelocityMetrics(
            txns_last_60s=txns_last_60s,
            unique_receivers_60s=unique_receivers_60s,
            passthrough_delta_sec=passthrough_delta_sec,
            is_mule_hopper=is_mule_hopper,
            is_frozen=is_frozen,
            redis_available=self._redis_available,
        )

    # ------------------------------------------------------------------
    # Risk & SHAP Transaction Caches (risk:txn:{txn_id}, shap:txn:{txn_id})
    # ------------------------------------------------------------------

    def store_txn_risk(
        self, txn_id: str, payload: Dict[str, Any], ttl_sec: int = 86400
    ) -> None:
        """Cache risk decision for a transaction at risk:txn:{txn_id}."""
        with self._lock:
            self._mem_txn_risk[txn_id] = payload
        if self._client is not None:
            try:
                self._client.set(
                    f"risk:txn:{txn_id}", json.dumps(payload, default=str), ex=ttl_sec
                )
            except Exception as exc:
                logger.warning("Redis store_txn_risk failed: %s", exc)

    def get_txn_risk(self, txn_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve cached risk decision for risk:txn:{txn_id}."""
        if self._client is not None:
            try:
                raw = self._client.get(f"risk:txn:{txn_id}")
                if raw:
                    return json.loads(raw)
            except Exception as exc:
                logger.warning("Redis get_txn_risk failed: %s", exc)
        with self._lock:
            return self._mem_txn_risk.get(txn_id)

    def store_txn_shap(
        self, txn_id: str, payload: Dict[str, Any], ttl_sec: int = 86400
    ) -> None:
        """Cache async SHAP explanation at shap:txn:{txn_id}."""
        with self._lock:
            self._mem_txn_shap[txn_id] = payload
        if self._client is not None:
            try:
                self._client.set(
                    f"shap:txn:{txn_id}", json.dumps(payload, default=str), ex=ttl_sec
                )
            except Exception as exc:
                logger.warning("Redis store_txn_shap failed: %s", exc)

    def get_txn_shap(self, txn_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve cached SHAP explanation for shap:txn:{txn_id}."""
        if self._client is not None:
            try:
                raw = self._client.get(f"shap:txn:{txn_id}")
                if raw:
                    return json.loads(raw)
            except Exception as exc:
                logger.warning("Redis get_txn_shap failed: %s", exc)
        with self._lock:
            return self._mem_txn_shap.get(txn_id)

    def get_recent_mule_graph(self) -> List[Dict[str, Any]]:
        """Return recent mule-hopping graph edges for the threat showcase."""
        with self._lock:
            return list(self._mem_edges[-25:])

    def check_rate_limit(
        self, bucket: str, limit: int, window_sec: int = 60
    ) -> bool:
        """Return True if request is allowed, False if rate limit exceeded."""
        now = time.time()
        if self._client is not None:
            try:
                key = f"ratelimit:{bucket}"
                pipe = self._client.pipeline(transaction=True)
                pipe.incr(key)
                pipe.expire(key, window_sec)
                count, _ = pipe.execute()
                return int(count) <= limit
            except Exception as exc:
                logger.warning("Redis check_rate_limit failed, using fallback: %s", exc)

        cutoff = now - window_sec
        with self._lock:
            timestamps = [t for t in self._mem_rate_limits[bucket] if t >= cutoff]
            if len(timestamps) >= limit:
                self._mem_rate_limits[bucket] = timestamps
                return False
            timestamps.append(now)
            self._mem_rate_limits[bucket] = timestamps
            return True

    # ------------------------------------------------------------------
    # Phase 2D: VPA Intelligence Cache, Report Counters & Invalidation
    # ------------------------------------------------------------------

    def get_cached_vpa_intelligence(self, vpa: str) -> Optional[Dict[str, Any]]:
        """Lookup cached Supabase VPA intelligence at reputation:cache:{vpa}."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                raw = self._client.get(f"reputation:cache:{vpa_norm}")
                if raw:
                    return json.loads(raw)
                return None
            except Exception as exc:
                logger.warning("Redis get_cached_vpa_intelligence failed: %s", exc)
        with self._lock:
            entry = self._mem_reputation_cache.get(vpa_norm)
            if entry is None:
                return None
            payload, expires_at = entry
            if time.time() > expires_at:
                del self._mem_reputation_cache[vpa_norm]
                return None
            return dict(payload)

    def cache_vpa_intelligence(
        self,
        vpa: str,
        payload: Dict[str, Any],
        ttl_sec: Optional[int] = None,
    ) -> None:
        """Cache VPA intelligence in Redis at reputation:cache:{vpa} with configurable TTL."""
        vpa_norm = vpa.strip().lower()
        ttl = ttl_sec if ttl_sec is not None else get_settings().REDIS_REPUTATION_CACHE_TTL_SEC
        with self._lock:
            self._mem_reputation_cache[vpa_norm] = (dict(payload), time.time() + ttl)
        if self._client is not None:
            try:
                self._client.set(
                    f"reputation:cache:{vpa_norm}",
                    json.dumps(payload, default=str),
                    ex=ttl,
                )
            except Exception as exc:
                logger.warning("Redis cache_vpa_intelligence failed: %s", exc)

    def invalidate_vpa_reputation_cache(self, vpa: str) -> None:
        """Invalidate cached VPA intelligence when reputation changes."""
        vpa_norm = vpa.strip().lower()
        with self._lock:
            self._mem_reputation_cache.pop(vpa_norm, None)
            self._mem_gemini_cache.pop(vpa_norm, None)
        if self._client is not None:
            try:
                self._client.delete(
                    f"reputation:cache:{vpa_norm}",
                    f"gemini:vpa:{vpa_norm}",
                )
            except Exception as exc:
                logger.warning("Redis invalidate_vpa_reputation_cache failed: %s", exc)

    def get_cached_gemini_vpa(self, vpa: str) -> Optional[Dict[str, Any]]:
        """Lookup cached Gemini VPA intelligence at gemini:vpa:{normalized_vpa}."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                raw = self._client.get(f"gemini:vpa:{vpa_norm}")
                if raw:
                    return json.loads(raw)
                return None
            except Exception as exc:
                logger.warning("Redis get_cached_gemini_vpa failed: %s", exc)
        with self._lock:
            entry = self._mem_gemini_cache.get(vpa_norm)
            if entry is None:
                return None
            payload, expires_at = entry
            if time.time() > expires_at:
                del self._mem_gemini_cache[vpa_norm]
                return None
            return dict(payload)

    def cache_gemini_vpa(
        self,
        vpa: str,
        payload: Dict[str, Any],
        ttl_sec: Optional[int] = None,
    ) -> None:
        """Cache validated Gemini VPA intelligence at gemini:vpa:{normalized_vpa}."""
        vpa_norm = vpa.strip().lower()
        ttl = ttl_sec if ttl_sec is not None else get_settings().GEMINI_CACHE_TTL_SEC
        with self._lock:
            self._mem_gemini_cache[vpa_norm] = (dict(payload), time.time() + ttl)
        if self._client is not None:
            try:
                self._client.set(
                    f"gemini:vpa:{vpa_norm}",
                    json.dumps(payload, default=str),
                    ex=ttl,
                )
            except Exception as exc:
                logger.warning("Redis cache_gemini_vpa failed: %s", exc)

    def invalidate_gemini_vpa_cache(self, vpa: str) -> None:
        """Invalidate cached Gemini VPA intelligence when authoritative threat data changes."""
        vpa_norm = vpa.strip().lower()
        with self._lock:
            self._mem_gemini_cache.pop(vpa_norm, None)
        if self._client is not None:
            try:
                self._client.delete(f"gemini:vpa:{vpa_norm}")
            except Exception as exc:
                logger.warning("Redis invalidate_gemini_vpa_cache failed: %s", exc)

    def increment_scam_report_counter(self, vpa: str, category: str) -> int:
        """Atomically increment scam report counter and update community report metadata."""
        vpa_norm = vpa.strip().lower()
        now_iso = str(time.time())
        with self._lock:
            self._mem_report_counts[vpa_norm] += 1
            count = self._mem_report_counts[vpa_norm]
            self._mem_report_meta[vpa_norm] = {
                "last_category": category,
                "latest_report_at": now_iso,
            }
        if self._client is not None:
            try:
                count_key = f"reputation:reports:count:{vpa_norm}"
                meta_key = f"reputation:reports:meta:{vpa_norm}"
                pipe = self._client.pipeline(transaction=True)
                pipe.incr(count_key)
                pipe.hset(
                    meta_key,
                    mapping={
                        "last_category": category,
                        "latest_report_at": now_iso,
                    },
                )
                results = pipe.execute()
                return int(results[0])
            except Exception as exc:
                logger.warning("Redis increment_scam_report_counter failed: %s", exc)
        return count

    def get_scam_report_stats_from_redis(self, vpa: str) -> Tuple[int, Dict[str, Any]]:
        """Retrieve scam report count and metadata from Redis or fallback."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.get(f"reputation:reports:count:{vpa_norm}")
                pipe.hgetall(f"reputation:reports:meta:{vpa_norm}")
                raw_count, raw_meta = pipe.execute()
                return (int(raw_count) if raw_count else 0), dict(raw_meta or {})
            except Exception as exc:
                logger.warning("Redis get_scam_report_stats_from_redis failed: %s", exc)
        with self._lock:
            return (
                int(self._mem_report_counts.get(vpa_norm, 0)),
                dict(self._mem_report_meta.get(vpa_norm, {})),
            )

    # ------------------------------------------------------------------
    # Phase 7: Crowdsourced Threat Intelligence Redis Sync
    # ------------------------------------------------------------------

    def record_threat_report_in_redis(self, vpa: str, category: str) -> int:
        """Atomically increment threat:reports:count:{vpa} and update threat:reports:meta:{vpa}."""
        vpa_norm = vpa.strip().lower()
        now_ts = str(time.time())
        with self._lock:
            self._mem_threat_counts[vpa_norm] += 1
            cnt = self._mem_threat_counts[vpa_norm]
            self._mem_threat_meta[vpa_norm] = {
                "last_category": category,
                "latest_report_at": now_ts,
            }
            self._mem_reputation_cache.pop(vpa_norm, None)

        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.incr(f"threat:reports:count:{vpa_norm}")
                pipe.hset(
                    f"threat:reports:meta:{vpa_norm}",
                    mapping={"last_category": category, "latest_report_at": now_ts},
                )
                pipe.delete(f"reputation:cache:{vpa_norm}", f"gemini:vpa:{vpa_norm}")
                results = pipe.execute()
                return int(results[0])
            except Exception as exc:
                logger.warning("Redis record_threat_report_in_redis failed: %s", exc)
        return cnt

    def sync_approved_threat_in_redis(
        self,
        vpa: str,
        category: str,
        report_id: int,
        moderator_id: str,
        ttl_sec: Optional[int] = None,
    ) -> bool:
        """Synchronize moderator-approved threat to threat:vpa:{vpa}, blacklist:vpa:{vpa}, and threat:feed:latest."""
        vpa_norm = vpa.strip().lower()
        ttl = ttl_sec if ttl_sec is not None else get_settings().REDIS_THREAT_TTL_SEC
        now_ts = time.time()
        threat_payload = {
            "vpa": vpa_norm,
            "scam_category": category,
            "report_id": report_id,
            "approved_by": moderator_id,
            "approved_at": now_ts,
            "status": "CONFIRMED_THREAT",
        }
        feed_item = {
            "vpa": vpa_norm,
            "scam_category": category,
            "report_id": report_id,
            "approved_at": now_ts,
        }
        with self._lock:
            self._mem_threat_vpas[vpa_norm] = threat_payload
            self._mem_blacklist[vpa_norm] = f"moderated:{category}"
            self._mem_reputation_cache.pop(vpa_norm, None)
            self._mem_gemini_cache.pop(vpa_norm, None)
            self._mem_threat_feed = [
                item for item in self._mem_threat_feed if item.get("vpa") != vpa_norm
            ]
            self._mem_threat_feed.insert(0, feed_item)
            self._mem_threat_feed = self._mem_threat_feed[:50]

        if self._client is not None:
            try:
                pipe = self._client.pipeline(transaction=True)
                pipe.set(
                    f"threat:vpa:{vpa_norm}",
                    json.dumps(threat_payload, default=str),
                    ex=ttl,
                )
                pipe.set(f"blacklist:vpa:{vpa_norm}", f"moderated:{category}", ex=ttl)
                pipe.lpush("threat:feed:latest", json.dumps(feed_item, default=str))
                pipe.ltrim("threat:feed:latest", 0, 49)
                pipe.delete(f"reputation:cache:{vpa_norm}", f"gemini:vpa:{vpa_norm}")
                pipe.execute()
                return True
            except Exception as exc:
                logger.warning("Redis sync_approved_threat_in_redis failed: %s", exc)
        return False

    def get_threat_vpa(self, vpa: str) -> Optional[Dict[str, Any]]:
        """Retrieve approved threat record from threat:vpa:{vpa}."""
        vpa_norm = vpa.strip().lower()
        if self._client is not None:
            try:
                raw = self._client.get(f"threat:vpa:{vpa_norm}")
                if raw:
                    return json.loads(raw)
            except Exception as exc:
                logger.warning("Redis get_threat_vpa failed: %s", exc)
        with self._lock:
            return self._mem_threat_vpas.get(vpa_norm)

    def get_threat_feed_latest(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Retrieve latest approved threats from threat:feed:latest without duplicates."""
        if self._client is not None:
            try:
                raw_items = self._client.lrange("threat:feed:latest", 0, max(0, limit - 1))
                seen = set()
                items: List[Dict[str, Any]] = []
                for raw in raw_items:
                    parsed = json.loads(raw)
                    vpa_val = parsed.get("vpa")
                    if vpa_val and vpa_val not in seen:
                        seen.add(vpa_val)
                        items.append(parsed)
                return items
            except Exception as exc:
                logger.warning("Redis get_threat_feed_latest failed: %s", exc)
        with self._lock:
            return list(self._mem_threat_feed[:limit])


_redis_service: Optional[RedisIntelligenceService] = None


def get_redis_service() -> RedisIntelligenceService:
    """Return singleton RedisIntelligenceService instance."""
    global _redis_service
    if _redis_service is None:
        _redis_service = RedisIntelligenceService()
    return _redis_service
