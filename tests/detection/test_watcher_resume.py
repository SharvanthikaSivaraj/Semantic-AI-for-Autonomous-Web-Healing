"""Restart safety: the watcher resumes from a persisted position instead of replaying the log."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets
import time

from fastapi.testclient import TestClient

from agent.schema import AppEvent
from service.detection.incident import IncidentStatus
from service.detection.watcher import EventWatcher
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.main import create_app
from service.pipeline import PipelineConfig

TEST_KEY = secrets.token_urlsafe(32)  # random per run: fixed keys are rejected as placeholders

BASE = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _exc_event(route: str, seconds: int, func: str = "handler") -> str:
    ev = AppEvent(
        timestamp=(BASE + timedelta(seconds=seconds)).isoformat(),
        route=route, method="GET", status_code=500, latency_ms=5.0,
        exception_type="ValueError", exception_message="boom",
        stack_trace=f'  File "/app/main.py", line 3, in {func}\n',
    )
    return ev.model_dump_json() + "\n"


def _append(path: Path, line: str) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(line)


def test_default_is_end_of_file_and_new_events_still_processed(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text(_exc_event("/old", 0))
    got = []
    w = EventWatcher(log, on_incident=got.append)  # no from_start, no saved position
    assert w.poll_once() == []  # existing history ignored
    _append(log, _exc_event("/new", 5))
    assert [i.route for i in w.poll_once()] == ["/new"]


def test_file_created_after_start_is_read_from_the_beginning(tmp_path):
    log = tmp_path / "events.jsonl"
    w = EventWatcher(log, on_incident=lambda i: None)
    assert w.poll_once() == []
    log.write_text(_exc_event("/first", 0))
    assert [i.route for i in w.poll_once()] == ["/first"]


def test_resume_from_saved_position_loses_nothing_and_replays_nothing(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text(_exc_event("/a", 0))
    saved = {}
    w1 = EventWatcher(log, on_incident=lambda i: None, from_start=True,
                      on_position=lambda ino, off: saved.update(pos=(ino, off)))
    assert [i.route for i in w1.poll_once()] == ["/a"]
    assert saved["pos"][1] == log.stat().st_size

    _append(log, _exc_event("/written-while-down", 10))  # service is "down"
    w2 = EventWatcher(log, on_incident=lambda i: None, saved_position=saved["pos"])
    assert [i.route for i in w2.poll_once()] == ["/written-while-down"]  # /a is NOT replayed


def test_rotation_or_truncation_while_down_reads_new_file_from_start(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text(_exc_event("/a", 0) * 3)
    ino, size = log.stat().st_ino, log.stat().st_size
    log.write_text(_exc_event("/fresh", 50))  # truncated: smaller than the saved offset
    w = EventWatcher(log, on_incident=lambda i: None, saved_position=(ino, size))
    assert [i.route for i in w.poll_once()] == ["/fresh"]
    # different inode, bigger file
    log2 = tmp_path / "rot.jsonl"
    log2.write_text(_exc_event("/x", 0))
    w2 = EventWatcher(log2, on_incident=lambda i: None, saved_position=(log2.stat().st_ino + 1, 1))
    assert [i.route for i in w2.poll_once()] == ["/x"]


def _service(tmp_path: Path, monkeypatch, from_start: bool):
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    monkeypatch.setenv("LOG_FILE_PATH", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("WATCH_FROM_START", "1" if from_start else "0")
    diag = DiagnosisService([FakeProvider([], available=False)], project_root=target)
    return create_app(
        db_path=tmp_path / "k.db", target_repo_path=target, proposals_dir=tmp_path / "props",
        diagnosis_service=diag, pipeline_config=PipelineConfig(signature_cooldown_seconds=0),
    )


def _wait_incidents(client, headers, n, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rows = client.get("/incidents", headers=headers).json()
        if len(rows) >= n:
            time.sleep(1.0)  # let any (unwanted) duplicates show up
            return client.get("/incidents", headers=headers).json()
        time.sleep(0.3)
    return client.get("/incidents", headers=headers).json()


def test_service_restart_does_not_recreate_handled_incidents_and_loses_no_events(tmp_path, monkeypatch):
    log = tmp_path / "events.jsonl"
    headers = {"X-API-Key": TEST_KEY}
    log.write_text("")  # service starts on an existing (empty) log
    with TestClient(_service(tmp_path, monkeypatch, from_start=False)) as client:
        _append(log, _exc_event("/orders", 0, "create_order"))
        rows = _wait_incidents(client, headers, 1)
        assert len(rows) == 1
        # Closed incident: a re-detected identical signature would create a NEW incident.
        client.app.state.repo.set_status(rows[0]["incident_id"], IncidentStatus.REJECTED)

    _append(log, _exc_event("/products", 20, "get_products"))  # written while the service was down

    with TestClient(_service(tmp_path, monkeypatch, from_start=False)) as client:
        rows = _wait_incidents(client, headers, 2)
        assert sorted(r["route"] for r in rows) == ["/orders", "/products"]  # nothing lost, nothing duplicated


def test_explicit_from_start_replay_is_deduped_against_known_signatures(tmp_path, monkeypatch):
    log = tmp_path / "events.jsonl"
    headers = {"X-API-Key": TEST_KEY}
    log.write_text(_exc_event("/orders", 0, "create_order"))
    with TestClient(_service(tmp_path, monkeypatch, from_start=True)) as client:
        rows = _wait_incidents(client, headers, 1)
        assert len(rows) == 1
        # NEEDS_ATTENTION (already the pipeline outcome) is an open status; resolve via REJECTED path below.
        client.app.state.repo.set_status(rows[0]["incident_id"], IncidentStatus.REJECTED)  # closed -> not "open"
    with TestClient(_service(tmp_path, monkeypatch, from_start=True)) as client:  # replays the whole log
        rows = _wait_incidents(client, headers, 2, timeout=6.0)
        assert len(rows) == 1
