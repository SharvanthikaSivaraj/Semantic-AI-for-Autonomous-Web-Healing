from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path
import re
from typing import Dict, List, Optional, Tuple, Union

from agent.schema import AppEvent
from service.detection.baseline import (
    BaselineStats,
    BaselineStore,
    DetectionConfig,
    parse_event_time,
)
from service.detection.incident import AnomalyType, BugCategory, Incident, Severity

_FRAME_RE = re.compile(r'File "([^"]+)", line (\d+), in ([^\s]+)')
_EXTERNAL_PATH_MARKERS = ("site-packages", "dist-packages", "Python.framework", "/lib/python")


def extract_innermost_frame(stack_trace: Optional[str]) -> str:
    """Return 'file:function:line' for the innermost project frame in a stack trace."""
    if not stack_trace:
        return "unknown:unknown:0"
    matches = _FRAME_RE.findall(stack_trace)
    for file_path, line_no, func_name in reversed(matches):
        if any(marker in file_path for marker in _EXTERNAL_PATH_MARKERS):
            continue
        return f"{Path(file_path).name}:{func_name}:{line_no}"
    if matches:
        file_path, line_no, func_name = matches[-1]
        return f"{Path(file_path).name}:{func_name}:{line_no}"
    return "unknown:unknown:0"


def exception_signature(event: AppEvent) -> str:
    frame = extract_innermost_frame(event.stack_trace)
    return f"{event.route}|{event.exception_type}|{frame}"


def categorize(
    target: Union[AppEvent, AnomalyType],
    anomaly_type: Optional[AnomalyType] = None,
) -> BugCategory:
    """Map an AppEvent or AnomalyType to a BugCategory."""
    if isinstance(target, AnomalyType):
        return BugCategory.TIMEOUT if target == AnomalyType.LATENCY_SPIKE else BugCategory.UNKNOWN

    event = target
    if anomaly_type == AnomalyType.LATENCY_SPIKE:
        return BugCategory.TIMEOUT

    exc_type = event.exception_type or ""
    exc_msg = event.exception_message or ""

    if "Timeout" in exc_type:
        return BugCategory.TIMEOUT
    if exc_type in ("AttributeError", "TypeError") and "NoneType" in exc_msg:
        return BugCategory.NULL_HANDLING
    if exc_type in ("KeyError", "ValueError", "ValidationError"):
        return BugCategory.VALIDATION
    return BugCategory.UNKNOWN


def _build_evidence(
    event: AppEvent,
    recent: List[dict],
    stats: BaselineStats,
) -> List[dict]:
    events_slice = (recent + [event.model_dump()])[-5:]
    stats_dict = asdict(stats)
    stats_dict["known_signatures"] = sorted(stats.known_signatures)
    return events_slice + [{"baseline": stats_dict}]


def evaluate(
    event: AppEvent,
    store: BaselineStore,
    config: Optional[DetectionConfig] = None,
) -> List[Incident]:
    """Evaluate a single AppEvent against rolling baselines and return any raised Incidents."""
    cfg = config or store.config
    now = parse_event_time(event.timestamp)
    baseline = store.get_or_create(event.route)
    stats_before = baseline.stats(now=now)
    recent = baseline.recent_events(limit=5)
    incidents: List[Incident] = []

    # 1. NEW_EXCEPTION: fires immediately without warm-up.
    if event.exception_type:
        sig = exception_signature(event)
        if sig not in baseline.known_signatures:
            baseline.add_signature(sig)
            severity = Severity.HIGH if event.status_code >= 500 else Severity.MEDIUM
            incidents.append(
                Incident(
                    created_at=event.timestamp,
                    route=event.route,
                    anomaly_type=AnomalyType.NEW_EXCEPTION,
                    severity=severity,
                    bug_category=categorize(event, AnomalyType.NEW_EXCEPTION),
                    signature=sig,
                    evidence=_build_evidence(event, recent, stats_before),
                )
            )

    # 2. HIGH_ERROR_RATE: after warm-up, 5xx rate >= 50% with >= 10 requests in last 60s.
    if event.status_code >= 500 and stats_before.count >= cfg.min_samples:
        projected_total = stats_before.count + 1
        projected_errors = round(stats_before.error_rate_5xx * stats_before.count) + 1
        projected_rate = projected_errors / projected_total
        projected_recent_1m = stats_before.recent_1m_count + 1
        if (
            projected_rate >= cfg.error_rate_threshold
            and projected_recent_1m >= cfg.error_rate_min_recent_1m
        ):
            incidents.append(
                Incident(
                    created_at=event.timestamp,
                    route=event.route,
                    anomaly_type=AnomalyType.HIGH_ERROR_RATE,
                    severity=Severity.HIGH,
                    bug_category=categorize(event, AnomalyType.HIGH_ERROR_RATE),
                    signature=f"{event.route}|HIGH_ERROR_RATE",
                    evidence=_build_evidence(event, recent, stats_before),
                )
            )

    # 3. LATENCY_SPIKE: after warm-up, latency > max(3 * baseline p95, 2000 ms).
    if stats_before.count >= cfg.min_samples:
        threshold_ms = max(cfg.latency_multiplier * stats_before.p95_ms, cfg.latency_floor_ms)
        if event.latency_ms > threshold_ms:
            severity = Severity.HIGH if event.latency_ms > cfg.latency_high_ms else Severity.MEDIUM
            incidents.append(
                Incident(
                    created_at=event.timestamp,
                    route=event.route,
                    anomaly_type=AnomalyType.LATENCY_SPIKE,
                    severity=severity,
                    bug_category=categorize(event, AnomalyType.LATENCY_SPIKE),
                    signature=f"{event.route}|LATENCY_SPIKE",
                    evidence=_build_evidence(event, recent, stats_before),
                )
            )

    return incidents


class IncidentDeduper:
    """Suppresses duplicate incidents within a cooldown window in event time."""

    def __init__(self, cooldown_seconds: int = 300) -> None:
        self.cooldown_seconds = cooldown_seconds
        self._active: Dict[Tuple[str, AnomalyType, str], Tuple[datetime, Incident]] = {}

    def check(self, incident: Incident, event_time: Optional[datetime] = None) -> bool:
        """Return True if the incident is new (or cooldown expired); False if deduped."""
        now = event_time or parse_event_time(incident.created_at)
        key = (incident.route, incident.anomaly_type, incident.signature)
        existing = self._active.get(key)
        if existing is not None:
            last_time, active_incident = existing
            if now - last_time < timedelta(seconds=self.cooldown_seconds):
                active_incident.evidence.extend(incident.evidence)
                return False
        self._active[key] = (now, incident)
        return True
