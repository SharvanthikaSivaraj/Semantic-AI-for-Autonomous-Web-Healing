from datetime import datetime, timedelta, timezone
from pathlib import Path

from agent.schema import AppEvent
from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.repository import KnowledgeRepository
from service.monitor import MonitorConfig, ResolutionMonitor


def _make_repo(tmp_path: Path) -> KnowledgeRepository:
    engine = create_db_engine(tmp_path / "mon.db")
    init_db(engine)
    return KnowledgeRepository(create_session_factory(engine))


def _approve_incident(repo: KnowledgeRepository, inc: Incident) -> None:
    repo.upsert_incident(inc)
    repo.set_status(inc.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.set_status(inc.incident_id, IncidentStatus.APPROVED)


def test_monitor_recurrence_triggers_fix_failed(tmp_path: Path):
    repo = _make_repo(tmp_path)
    inc = Incident(
        route="/orders/{order_id}",
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=BugCategory.NULL_HANDLING,
        signature="/orders/{order_id}|AttributeError|main.py:get_order:56",
    )
    _approve_incident(repo, inc)

    failed_calls = []
    mon = ResolutionMonitor(
        repo=repo,
        config=MonitorConfig(min_requests=5, window_minutes=10, max_hours=24),
        on_fix_failed=lambda row, w: failed_calls.append((row.incident_id, w.recurrences)),
    )
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    mon.start_watch(inc, started_at=t0)

    ev = AppEvent(
        timestamp=(t0 + timedelta(minutes=2)).isoformat(),
        route="/orders/{order_id}",
        method="GET",
        status_code=500,
        latency_ms=10.0,
        exception_type="AttributeError",
        exception_message="'NoneType' object has no attribute 'id'",
        stack_trace='  File "/app/demo_app/main.py", line 56, in get_order\n',
    )
    mon.process_event(ev)

    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle["incident"].status == IncidentStatus.FIX_FAILED.value
    assert bundle["watch"].state == "failed"
    assert len(failed_calls) == 1


def test_monitor_clean_traffic_resolves_and_persists_across_restart(tmp_path: Path):
    repo = _make_repo(tmp_path)
    inc = Incident(
        route="/products",
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=BugCategory.VALIDATION,
        signature="/products|KeyError|main.py:get_products:35",
    )
    _approve_incident(repo, inc)

    cfg = MonitorConfig(min_requests=5, window_minutes=10, max_hours=24)
    mon1 = ResolutionMonitor(repo=repo, config=cfg)
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    mon1.start_watch(inc, started_at=t0)

    # Feed 3 requests before restart
    for i in range(3):
        mon1.process_event(
            AppEvent(
                timestamp=(t0 + timedelta(minutes=i + 1)).isoformat(),
                route="/products",
                method="GET",
                status_code=200,
                latency_ms=15.0,
            )
        )

    # Simulate service restart: new ResolutionMonitor on the same DB
    mon2 = ResolutionMonitor(repo=repo, config=cfg)
    assert len(repo.list_active_watches()) == 1
    assert repo.get_watch(inc.incident_id).successes_since == 3

    for i in range(3, 5):
        mon2.process_event(
            AppEvent(
                timestamp=(t0 + timedelta(minutes=10 + i)).isoformat(),
                route="/products",
                method="GET",
                status_code=200,
                latency_ms=15.0,
            )
        )

    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle["incident"].status == IncidentStatus.RESOLVED.value
    assert bundle["watch"].state == "resolved"


def test_monitor_insufficient_traffic_inconclusive_then_times_out(tmp_path: Path):
    repo = _make_repo(tmp_path)
    inc = Incident(
        route="/orders",
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=BugCategory.NULL_HANDLING,
        signature="/orders|AttributeError|main.py:create_order:44",
    )
    _approve_incident(repo, inc)

    mon = ResolutionMonitor(
        repo=repo,
        config=MonitorConfig(min_requests=20, window_minutes=15, max_hours=24),
    )
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    mon.start_watch(inc, started_at=t0)

    # Past 15m window, only 1 request -> inconclusive
    mon.process_event(
        AppEvent(
            timestamp=(t0 + timedelta(minutes=20)).isoformat(),
            route="/orders",
            method="GET",
            status_code=200,
            latency_ms=10.0,
        )
    )
    assert repo.get_watch(inc.incident_id).state == "inconclusive"
    assert repo.get_incident_bundle(inc.incident_id)["incident"].status == IncidentStatus.APPROVED.value

    # Past 24h deadline -> timed_out quietly
    mon.process_event(
        AppEvent(
            timestamp=(t0 + timedelta(hours=25)).isoformat(),
            route="/orders",
            method="GET",
            status_code=200,
            latency_ms=10.0,
        )
    )
    assert repo.get_watch(inc.incident_id).state == "timed_out"


def test_monitor_static_scan_resolves_when_finding_disappears(tmp_path: Path):
    repo = _make_repo(tmp_path)
    target = tmp_path / "app"
    target.mkdir()
    main_py = target / "main.py"
    main_py.write_text(
        "def report(orders):\n    return orders[:len(orders) - 1]\n",
        encoding="utf-8",
    )
    sig = f"static|off_by_one|{main_py.resolve()}:2"
    inc = Incident(
        route="/report",
        anomaly_type=AnomalyType.STATIC_SCAN,
        severity=Severity.MEDIUM,
        bug_category=BugCategory.OFF_BY_ONE,
        signature=sig,
    )
    _approve_incident(repo, inc)

    mon = ResolutionMonitor(
        repo=repo,
        config=MonitorConfig(rescan_minutes=5),
        target_repo_path=target,
    )
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    watch = mon.start_watch(inc, started_at=t0)
    assert watch.state == "watching"

    # Human applies fix -> finding gone -> rescan resolves it
    main_py.write_text("def report(orders):\n    return orders\n", encoding="utf-8")
    mon.check_static_watches(now=t0 + timedelta(minutes=6))

    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle["incident"].status == IncidentStatus.RESOLVED.value
    assert bundle["watch"].state == "resolved"
