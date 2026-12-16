from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
from typing import Callable, Optional

from agent.schema import AppEvent
from service.detection.baseline import parse_event_time
from service.detection.incident import AnomalyType, Incident, IncidentStatus
from service.detection.rules import exception_signature
from service.detection.static_scan import scan_source
from service.knowledge.models import IncidentRow, WatchRow
from service.knowledge.repository import KnowledgeRepository

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class MonitorConfig:
    min_requests: int = 20
    window_minutes: int = 15
    max_hours: int = 24
    rescan_minutes: int = 5

    @classmethod
    def from_env(cls) -> "MonitorConfig":
        return cls(
            min_requests=int(os.getenv("MONITOR_MIN_REQUESTS", "20")),
            window_minutes=int(os.getenv("MONITOR_WINDOW_MINUTES", "15")),
            max_hours=int(os.getenv("MONITOR_MAX_HOURS", "24")),
            rescan_minutes=int(os.getenv("MONITOR_RESCAN_MINUTES", "5")),
        )


class ResolutionMonitor:
    """Monitors APPROVED incidents post-apply using event timestamps and read-only static rescans."""

    def __init__(
        self,
        repo: KnowledgeRepository,
        config: Optional[MonitorConfig] = None,
        target_repo_path: Optional[Path | str] = None,
        on_fix_failed: Optional[Callable[[IncidentRow, WatchRow], None]] = None,
    ) -> None:
        self.repo = repo
        self.config = config or MonitorConfig.from_env()
        self.target_repo_path = Path(target_repo_path or os.getenv("TARGET_APP_PATH") or ".").resolve()
        self.on_fix_failed = on_fix_failed

    def _static_finding_present(self, signature: str) -> bool:
        findings = scan_source([self.target_repo_path])
        return any(f.signature == signature for f in findings)

    def start_watch(
        self,
        incident: IncidentRow | Incident,
        started_at: Optional[datetime] = None,
    ) -> WatchRow:
        start_dt = started_at or datetime.now(timezone.utc)
        deadline_dt = start_dt + timedelta(hours=self.config.max_hours)

        inc_id = incident.incident_id
        sig = incident.signature
        route = incident.route
        anom = incident.anomaly_type.value if hasattr(incident.anomaly_type, "value") else str(incident.anomaly_type)

        watch = self.repo.upsert_watch(
            incident_id=inc_id,
            signature=sig,
            route=route,
            anomaly_type=anom,
            started_at=start_dt.isoformat(),
            deadline=deadline_dt.isoformat(),
            state="watching",
        )

        # For static-scan incidents, immediately check if the finding is already gone.
        if anom == AnomalyType.STATIC_SCAN.value and sig:
            if not self._static_finding_present(sig):
                updated = self.repo.update_watch_and_status(inc_id, IncidentStatus.RESOLVED, state="resolved")
                return updated or watch

        return watch

    def process_event(self, event: AppEvent) -> None:
        active = self.repo.list_active_watches()
        if not active:
            return

        event_dt = parse_event_time(event.timestamp)
        ev_sig = exception_signature(event) if event.exception_type else None

        for watch in active:
            if watch.anomaly_type == AnomalyType.STATIC_SCAN.value:
                continue

            started_dt = parse_event_time(watch.started_at)
            deadline_dt = parse_event_time(watch.deadline)
            if event_dt < started_dt:
                continue

            # Recurrence check: same exception signature seen again after approval.
            if ev_sig and watch.signature and ev_sig == watch.signature:
                new_rec = watch.recurrences + 1
                # Watch state and incident status commit together (a crash cannot split them).
                updated_watch = self.repo.update_watch_and_status(
                    watch.incident_id,
                    IncidentStatus.FIX_FAILED,
                    recurrences=new_rec,
                    last_event_at=event.timestamp,
                    state="failed",
                )
                bundle = self.repo.get_incident_bundle(watch.incident_id)
                if self.on_fix_failed and bundle and updated_watch:
                    try:
                        self.on_fix_failed(bundle["incident"], updated_watch)
                    except Exception as exc:
                        logger.warning("on_fix_failed callback failed: %s", type(exc).__name__)
                continue

            if event.route != watch.route:
                continue

            successes = watch.successes_since
            if 200 <= event.status_code < 300:
                successes += 1

            elapsed_s = (event_dt - started_dt).total_seconds()
            window_s = self.config.window_minutes * 60

            if successes >= self.config.min_requests and elapsed_s >= window_s and watch.recurrences == 0:
                self.repo.update_watch_and_status(
                    watch.incident_id,
                    IncidentStatus.RESOLVED,
                    successes_since=successes,
                    last_event_at=event.timestamp,
                    state="resolved",
                )
            elif event_dt >= deadline_dt:
                self.repo.update_watch(
                    watch.incident_id,
                    successes_since=successes,
                    last_event_at=event.timestamp,
                    state="timed_out",
                )
            elif elapsed_s >= window_s and successes < self.config.min_requests:
                self.repo.update_watch(
                    watch.incident_id,
                    successes_since=successes,
                    last_event_at=event.timestamp,
                    state="inconclusive",
                )
            else:
                self.repo.update_watch(
                    watch.incident_id,
                    successes_since=successes,
                    last_event_at=event.timestamp,
                )

    def check_static_watches(self, now: Optional[datetime] = None) -> None:
        ref_now = now or datetime.now(timezone.utc)
        active = self.repo.list_active_watches()
        for watch in active:
            if watch.anomaly_type != AnomalyType.STATIC_SCAN.value:
                continue
            deadline_dt = parse_event_time(watch.deadline)
            last_scan = parse_event_time(watch.last_scan_at or watch.started_at)
            if (ref_now - last_scan).total_seconds() < self.config.rescan_minutes * 60:
                continue

            if watch.signature and not self._static_finding_present(watch.signature):
                self.repo.update_watch_and_status(
                    watch.incident_id,
                    IncidentStatus.RESOLVED,
                    last_scan_at=ref_now.isoformat(),
                    state="resolved",
                )
            elif ref_now >= deadline_dt:
                self.repo.update_watch(
                    watch.incident_id,
                    last_scan_at=ref_now.isoformat(),
                    state="timed_out",
                )
            else:
                self.repo.update_watch(
                    watch.incident_id,
                    last_scan_at=ref_now.isoformat(),
                )
