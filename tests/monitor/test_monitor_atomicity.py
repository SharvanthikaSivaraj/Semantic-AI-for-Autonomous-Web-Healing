"""Monitor transitions: watch state and incident status commit together (fault injection, ':raise' mode)."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent.schema import AppEvent
from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.faults import FaultInjected
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.repository import KnowledgeRepository
from service.monitor import MonitorConfig, ResolutionMonitor

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
SIG = "/orders/{order_id}|AttributeError|main.py:get_order:56"


def _setup(tmp_path: Path, anomaly: AnomalyType = AnomalyType.NEW_EXCEPTION, signature: str = SIG):
    engine = create_db_engine(tmp_path / "mon.db")
    init_db(engine)
    repo = KnowledgeRepository(create_session_factory(engine))
    inc = Incident(route="/orders/{order_id}", anomaly_type=anomaly, severity=Severity.HIGH,
                   bug_category=BugCategory.NULL_HANDLING, signature=signature)
    repo.upsert_incident(inc)
    repo.set_status(inc.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.set_status(inc.incident_id, IncidentStatus.APPROVED)
    mon = ResolutionMonitor(repo=repo, config=MonitorConfig(min_requests=2, window_minutes=1, max_hours=24))
    return repo, inc, mon


def _event(minutes: float, status: int = 500) -> AppEvent:
    return AppEvent(
        timestamp=(T0 + timedelta(minutes=minutes)).isoformat(), route="/orders/{order_id}", method="GET",
        status_code=status, latency_ms=5.0,
        exception_type="AttributeError" if status >= 500 else None,
        exception_message="'NoneType' object has no attribute 'id'" if status >= 500 else None,
        stack_trace='  File "/app/demo_app/main.py", line 56, in get_order\n' if status >= 500 else None,
    )


def _state(repo, inc):
    b = repo.get_incident_bundle(inc.incident_id)
    return b["incident"].status, b["watch"].state


def test_fix_failed_is_all_or_nothing(tmp_path, monkeypatch):
    repo, inc, mon = _setup(tmp_path)
    mon.start_watch(inc, started_at=T0)
    monkeypatch.setenv("HEALING_FAULT_POINT", "between_watch_and_status:raise")
    with pytest.raises(FaultInjected):
        mon.process_event(_event(2))
    assert _state(repo, inc) == ("APPROVED", "watching")  # nothing half-applied
    monkeypatch.delenv("HEALING_FAULT_POINT")
    mon.process_event(_event(3))
    assert _state(repo, inc) == ("FIX_FAILED", "failed")


def test_resolved_is_all_or_nothing(tmp_path, monkeypatch):
    repo, inc, mon = _setup(tmp_path)
    mon.start_watch(inc, started_at=T0)
    mon.process_event(_event(0.5, status=200))
    monkeypatch.setenv("HEALING_FAULT_POINT", "between_watch_and_status:raise")
    with pytest.raises(FaultInjected):
        mon.process_event(_event(2, status=200))
    assert _state(repo, inc) == ("APPROVED", "watching")
    monkeypatch.delenv("HEALING_FAULT_POINT")
    mon.process_event(_event(2.5, status=200))
    assert _state(repo, inc) == ("RESOLVED", "resolved")


def test_static_resolution_is_all_or_nothing(tmp_path, monkeypatch):
    repo, inc, mon = _setup(tmp_path, AnomalyType.STATIC_SCAN, "static|off_by_one|gone.py:1")
    monkeypatch.setenv("HEALING_FAULT_POINT", "between_watch_and_status:raise")
    with pytest.raises(FaultInjected):
        mon.start_watch(inc, started_at=T0)  # finding already gone -> immediate RESOLVED
    status, watch_state = _state(repo, inc)
    assert (status, watch_state) == ("APPROVED", "watching")
    monkeypatch.delenv("HEALING_FAULT_POINT")
    mon.check_static_watches(now=T0 + timedelta(hours=1))
    assert _state(repo, inc) == ("RESOLVED", "resolved")
