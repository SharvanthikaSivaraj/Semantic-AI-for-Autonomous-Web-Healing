from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

from agent.schema import AppEvent
from service.detection.baseline import BaselineStore, DetectionConfig, parse_event_time
from service.detection.incident import AnomalyType, BugCategory, Incident, Severity
from service.detection.rules import IncidentDeduper, categorize, evaluate
from service.detection.static_scan import scan_source
from service.detection.watcher import EventWatcher


def _ts(base: datetime, seconds: float) -> str:
    return (base + timedelta(seconds=seconds)).isoformat()


def _event(
    base: datetime,
    offset_s: float,
    route: str = "/orders/{order_id}",
    status_code: int = 200,
    latency_ms: float = 50.0,
    exception_type: str | None = None,
    exception_message: str | None = None,
    stack_trace: str | None = None,
) -> AppEvent:
    return AppEvent(
        timestamp=_ts(base, offset_s),
        route=route,
        method="GET",
        status_code=status_code,
        latency_ms=latency_ms,
        exception_type=exception_type,
        exception_message=exception_message,
        stack_trace=stack_trace,
    )


def test_new_exception_fires_once_and_dedupes():
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    store = BaselineStore()
    deduper = IncidentDeduper(cooldown_seconds=300)
    trace = (
        'Traceback (most recent call last):\n'
        '  File "/app/demo_app/main.py", line 56, in get_order\n'
        '    return {"id": order.id}\n'
        "AttributeError: 'NoneType' object has no attribute 'id'\n"
    )

    ev1 = _event(
        base,
        0,
        status_code=500,
        exception_type="AttributeError",
        exception_message="'NoneType' object has no attribute 'id'",
        stack_trace=trace,
    )
    incs1 = evaluate(ev1, store)
    assert len(incs1) == 1
    assert incs1[0].anomaly_type == AnomalyType.NEW_EXCEPTION
    assert incs1[0].severity == Severity.HIGH
    assert incs1[0].bug_category == BugCategory.NULL_HANDLING
    assert "main.py:get_order:56" in incs1[0].signature
    assert deduper.check(incs1[0], parse_event_time(ev1.timestamp)) is True
    store.update(ev1)

    # Second identical exception 30s later: neither evaluate nor deduper emits a new incident.
    ev2 = _event(
        base,
        30,
        status_code=500,
        exception_type="AttributeError",
        exception_message="'NoneType' object has no attribute 'id'",
        stack_trace=trace,
    )
    assert evaluate(ev2, store) == []

    # Also verify IncidentDeduper directly suppresses identical incidents within cooldown.
    dup_inc = Incident(
        created_at=_ts(base, 60),
        route=incs1[0].route,
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        signature=incs1[0].signature,
        evidence=[{"extra": True}],
    )
    assert deduper.check(dup_inc, parse_event_time(dup_inc.created_at)) is False
    assert {"extra": True} in incs1[0].evidence


def test_4xx_responses_never_create_incidents():
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    store = BaselineStore()

    for i in range(30):
        ev = _event(base, i * 2, route="/items/{id}", status_code=404, latency_ms=40.0)
        assert evaluate(ev, store) == []
        store.update(ev)


def test_latency_spike_warmup_detection_and_baseline_isolation():
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    cfg = DetectionConfig(min_samples=20)
    store = BaselineStore(config=cfg)

    # During warm-up (< 20 samples), even a 10s spike does not fire LATENCY_SPIKE.
    for i in range(19):
        lat = 10000.0 if i == 5 else 50.0
        ev = _event(base, i, route="/products", latency_ms=lat)
        assert evaluate(ev, store, cfg) == []
        store.update(ev)

    # Add one more normal sample to reach 20.
    ev20 = _event(base, 20, route="/products", latency_ms=50.0)
    assert evaluate(ev20, store, cfg) == []
    store.update(ev20)

    p95_before = store.stats("/products", parse_event_time(ev20.timestamp)).p95_ms

    # After warm-up, a 10s request triggers HIGH LATENCY_SPIKE.
    spike = _event(base, 25, route="/products", latency_ms=10000.0)
    incs = evaluate(spike, store, cfg)
    assert len(incs) == 1
    assert incs[0].anomaly_type == AnomalyType.LATENCY_SPIKE
    assert incs[0].severity == Severity.HIGH
    assert incs[0].bug_category == BugCategory.TIMEOUT

    # Exclude spike from latency baseline as watcher does.
    store.update(spike, exclude_latency=True)
    p95_after = store.stats("/products", parse_event_time(spike.timestamp)).p95_ms
    assert p95_after == p95_before


def test_high_error_rate_fires_over_50_percent():
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    cfg = DetectionConfig(min_samples=20)
    store = BaselineStore(config=cfg)

    # 20 normal 200s for warm-up, spread over 200s.
    for i in range(20):
        ev = _event(base, i * 10, route="/orders", status_code=200, latency_ms=40.0)
        evaluate(ev, store, cfg)
        store.update(ev)

    # Now send 21 500s within 21s -> crosses 50% error rate with >= 10 requests in last 60s.
    fired = []
    for j in range(21):
        ev = _event(base, 200 + j, route="/orders", status_code=500, latency_ms=40.0)
        incs = evaluate(ev, store, cfg)
        fired.extend(i for i in incs if i.anomaly_type == AnomalyType.HIGH_ERROR_RATE)
        store.update(ev)

    assert len(fired) >= 1
    assert fired[0].severity == Severity.HIGH


def test_15_minutes_normal_traffic_zero_false_positives():
    rng = random.Random(42)
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    store = BaselineStore()
    deduper = IncidentDeduper()

    # 15 minutes at ~3 req/s = 2700 requests across routes, jittered 20-120ms, occasional 404s.
    routes = ["/products", "/orders", "/orders/{order_id}", "/report"]
    all_incidents: list[Incident] = []
    for i in range(2700):
        route = routes[i % len(routes)]
        status = 404 if (i % 50 == 0 and route == "/orders/{order_id}") else 200
        ev = _event(
            base,
            i * 0.33,
            route=route,
            status_code=status,
            latency_ms=rng.uniform(20.0, 120.0),
        )
        for inc in evaluate(ev, store):
            if deduper.check(inc, parse_event_time(ev.timestamp)):
                all_incidents.append(inc)
        store.update(ev)

    assert all_incidents == []


def test_categorize_mappings():
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert (
        categorize(_event(base, 0, exception_type="AttributeError", exception_message="'NoneType' has no attr"))
        == BugCategory.NULL_HANDLING
    )
    assert (
        categorize(_event(base, 0, exception_type="TypeError", exception_message="unsupported NoneType"))
        == BugCategory.NULL_HANDLING
    )
    assert categorize(_event(base, 0, exception_type="KeyError")) == BugCategory.VALIDATION
    assert categorize(_event(base, 0, exception_type="ValueError")) == BugCategory.VALIDATION
    assert categorize(_event(base, 0, exception_type="ValidationError")) == BugCategory.VALIDATION
    assert categorize(_event(base, 0, exception_type="ReadTimeout")) == BugCategory.TIMEOUT
    assert categorize(AnomalyType.LATENCY_SPIKE) == BugCategory.TIMEOUT
    assert categorize(_event(base, 0, exception_type="ZeroDivisionError")) == BugCategory.UNKNOWN


def test_static_scan_detects_seeded_patterns_and_ignores_clean_file(tmp_path: Path):
    buggy_file = tmp_path / "buggy.py"
    buggy_file.write_text(
        'import httpx\n'
        'from fastapi import FastAPI\n'
        'app = FastAPI()\n\n'
        '@app.get("/report")\n'
        'def report(items):\n'
        '    return items[:len(items) - 1]\n\n'
        '@app.get("/health-check")\n'
        'def health_check():\n'
        '    return httpx.get("https://example.com")\n',
        encoding="utf-8",
    )

    clean_file = tmp_path / "clean.py"
    clean_file.write_text(
        'import httpx\n'
        'def ok(items):\n'
        '    r = httpx.get("https://example.com", timeout=5.0)\n'
        '    return items[:len(items)], r.status_code\n',
        encoding="utf-8",
    )

    incidents = scan_source([buggy_file])
    assert len(incidents) == 2
    by_cat = {inc.bug_category: inc for inc in incidents}
    assert BugCategory.OFF_BY_ONE in by_cat
    assert by_cat[BugCategory.OFF_BY_ONE].route == "/report"
    assert BugCategory.TIMEOUT in by_cat
    assert by_cat[BugCategory.TIMEOUT].route == "/health-check"
    assert all(inc.anomaly_type == AnomalyType.STATIC_SCAN for inc in incidents)
    assert all(inc.signature.startswith("static|") for inc in incidents)

    assert scan_source([clean_file]) == []


def test_watcher_handles_malformed_partial_and_truncated_files(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"
    emitted: list[Incident] = []
    watcher = EventWatcher(log_path=log_file, on_incident=emitted.append, from_start=True)

    # File doesn't exist yet.
    assert watcher.poll_once() == []

    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    ev1 = _event(
        base,
        0,
        route="/orders/{order_id}",
        status_code=500,
        exception_type="AttributeError",
        exception_message="'NoneType' object has no attribute 'id'",
        stack_trace='  File "/app/demo_app/main.py", line 56, in get_order\n',
    )
    ev2 = _event(
        base,
        10,
        route="/products",
        status_code=500,
        exception_type="KeyError",
        exception_message="'name'",
        stack_trace='  File "/app/demo_app/main.py", line 35, in get_products\n',
    )

    ev2_json = ev2.model_dump_json()
    half = len(ev2_json) // 2

    # Write: 1 valid line + 1 malformed line + 1 partial line (no trailing newline).
    log_file.write_text(
        ev1.model_dump_json() + "\n" + "{not valid json\n" + ev2_json[:half],
        encoding="utf-8",
    )

    first_batch = watcher.poll_once()
    assert len(first_batch) == 1
    assert first_batch[0].route == "/orders/{order_id}"
    assert watcher.malformed_count == 1

    # Complete the partial line.
    with log_file.open("a", encoding="utf-8") as f:
        f.write(ev2_json[half:] + "\n")

    second_batch = watcher.poll_once()
    assert len(second_batch) == 1
    assert second_batch[0].route == "/products"

    # Truncate file and write a new event on a different route.
    ev3 = _event(
        base,
        20,
        route="/orders",
        status_code=500,
        exception_type="ValueError",
        exception_message="bad value",
        stack_trace='  File "/app/demo_app/main.py", line 44, in create_order\n',
    )
    log_file.write_text(ev3.model_dump_json() + "\n", encoding="utf-8")

    third_batch = watcher.poll_once()
    assert len(third_batch) == 1
    assert third_batch[0].route == "/orders"
    assert len(emitted) == 3
