from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Deque, Dict, List, Optional, Set

from agent.schema import AppEvent


def parse_event_time(timestamp: str) -> datetime:
    """Parse an ISO timestamp string into a timezone-aware UTC datetime."""
    dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass(frozen=True)
class DetectionConfig:
    window_seconds: int = 300
    max_events: int = 500
    min_samples: int = 20
    error_rate_threshold: float = 0.50
    error_rate_min_recent_1m: int = 10
    latency_multiplier: float = 3.0
    latency_floor_ms: float = 2000.0
    latency_high_ms: float = 5000.0
    cooldown_seconds: int = 300


@dataclass(frozen=True)
class BaselineStats:
    route: str
    count: int
    recent_1m_count: int
    error_rate_5xx: float
    p50_ms: float
    p95_ms: float
    known_signatures: Set[str]


def _percentile(sorted_vals: List[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = q * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class RouteBaseline:
    """Per-route rolling window keyed by event timestamp (deterministic on replay)."""

    def __init__(self, route: str, config: Optional[DetectionConfig] = None) -> None:
        self.route = route
        self.config = config or DetectionConfig()
        # Store (event_dt, event) tuples ordered by arrival.
        self._events: Deque[tuple[datetime, AppEvent]] = deque(maxlen=self.config.max_events)
        # Keep non-spike latencies separate so a single spike never inflates p95.
        self._latencies: Deque[tuple[datetime, float]] = deque(maxlen=self.config.max_events)
        self.known_signatures: Set[str] = set()

    def _prune(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.config.window_seconds)
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()
        while self._latencies and self._latencies[0][0] < cutoff:
            self._latencies.popleft()

    def update(self, event: AppEvent, exclude_latency: bool = False) -> None:
        now = parse_event_time(event.timestamp)
        self._prune(now)
        self._events.append((now, event))
        if not exclude_latency:
            self._latencies.append((now, event.latency_ms))

    def add_signature(self, signature: str) -> None:
        self.known_signatures.add(signature)

    def recent_events(self, limit: int = 5) -> List[dict]:
        items = list(self._events)[-limit:]
        return [ev.model_dump() for _, ev in items]

    def stats(self, now: Optional[datetime] = None) -> BaselineStats:
        if now is not None:
            self._prune(now)
        elif self._events:
            self._prune(self._events[-1][0])

        total = len(self._events)
        if total == 0:
            return BaselineStats(
                route=self.route,
                count=0,
                recent_1m_count=0,
                error_rate_5xx=0.0,
                p50_ms=0.0,
                p95_ms=0.0,
                known_signatures=set(self.known_signatures),
            )

        ref_now = now or self._events[-1][0]
        one_min_ago = ref_now - timedelta(seconds=60)
        recent_1m_count = sum(1 for ts, _ in self._events if ts >= one_min_ago)
        # Only 5xx counts as an error; 4xx is treated as normal client traffic.
        errors_5xx = sum(1 for _, ev in self._events if ev.status_code >= 500)
        error_rate = errors_5xx / total

        sorted_lat = sorted(lat for _, lat in self._latencies)
        return BaselineStats(
            route=self.route,
            count=total,
            recent_1m_count=recent_1m_count,
            error_rate_5xx=error_rate,
            p50_ms=_percentile(sorted_lat, 0.50),
            p95_ms=_percentile(sorted_lat, 0.95),
            known_signatures=set(self.known_signatures),
        )


class BaselineStore:
    """Collection of per-route rolling baselines."""

    def __init__(self, config: Optional[DetectionConfig] = None) -> None:
        self.config = config or DetectionConfig()
        self._routes: Dict[str, RouteBaseline] = {}

    def get_or_create(self, route: str) -> RouteBaseline:
        if route not in self._routes:
            self._routes[route] = RouteBaseline(route=route, config=self.config)
        return self._routes[route]

    def update(self, event: AppEvent, exclude_latency: bool = False) -> None:
        self.get_or_create(event.route).update(event, exclude_latency=exclude_latency)

    def stats(self, route: str, now: Optional[datetime] = None) -> BaselineStats:
        return self.get_or_create(route).stats(now=now)
