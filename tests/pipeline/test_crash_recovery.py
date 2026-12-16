"""Crash safety for queued work (audit V2 L5-07): kill -9 at any point loses nothing and duplicates nothing."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import subprocess
import sys
import time

from agent.schema import AppEvent
from service.detection.incident import AnomalyType, Incident, IncidentStatus, Severity
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.diagnosis.schema import Diagnosis
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.repository import KnowledgeRepository
from service.pipeline import Pipeline, PipelineConfig

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CHILD = Path(__file__).resolve().parent / "_crash_child.py"
BASE = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
NO_PATCH = json.dumps(
    {"root_cause": "rc", "reasoning": "r", "confidence": 0.5, "proposed_patch": None, "regression_test": None}
)


def _event(route: str, seconds: int) -> str:
    return AppEvent(
        timestamp=(BASE + timedelta(seconds=seconds)).isoformat(), route=route, method="GET", status_code=500,
        latency_ms=5.0, exception_type="ValueError", exception_message="boom",
        stack_trace=f'  File "/app/main.py", line 3, in handler_{route.strip("/")}\n',
    ).model_dump_json() + "\n"


def _append(path: Path, line: str) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(line)


def _wait(cond, timeout: float = 30.0, what: str = "condition") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if cond():
                return
        except sqlite3.OperationalError:
            pass  # table not created yet / momentarily locked
        time.sleep(0.1)
    raise AssertionError(f"timed out waiting for {what}")


def _query(workdir: Path, sql: str) -> list[tuple]:
    con = sqlite3.connect(f"file:{workdir / 'k.db'}?mode=ro", uri=True, timeout=5)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def _llm_calls(workdir: Path) -> int:
    log = workdir / "llm_calls.log"
    return len(log.read_text().splitlines()) if log.exists() else 0


def _start(workdir: Path, mode: str, fault: str = "") -> subprocess.Popen:
    (workdir / f"ready_{mode}").unlink(missing_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.endswith(("_API_KEY", "_TOKEN"))}
    env.update(
        SERVICE_API_KEY=secrets.token_urlsafe(32), LOG_FILE_PATH=str(workdir / "events.jsonl"),
        WATCH_FROM_START="0", PYTHONPATH=str(REPO_ROOT), DISCORD_WEBHOOK_URL="",
        HEALING_FAULT_POINT=fault,
    )
    proc = subprocess.Popen(
        [sys.executable, str(CHILD), mode, str(workdir)], cwd=str(REPO_ROOT), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    _wait(lambda: (workdir / f"ready_{mode}").exists() or proc.poll() is not None, 60, f"{mode} child ready")
    assert proc.poll() is None, "child exited during startup"
    return proc


def _kill9(proc: subprocess.Popen) -> None:
    os.killpg(proc.pid, signal.SIGKILL)
    proc.wait(timeout=10)


def _workdir(tmp_path: Path) -> Path:
    (tmp_path / "target").mkdir()
    (tmp_path / "events.jsonl").write_text("")
    return tmp_path


def _statuses(workdir: Path) -> dict[str, str]:
    return dict(_query(workdir, "SELECT route, status FROM incidents"))


def _settled(workdir: Path, expected: dict[str, str]) -> bool:
    """The real "done" condition: final statuses AND no run left without finished_at."""
    return (
        _statuses(workdir) == expected
        and _query(workdir, "SELECT COUNT(*) FROM pipeline_runs WHERE finished_at IS NULL")[0][0] == 0
    )


def _assert_consistent(workdir: Path) -> None:
    """Invariant: an incident that left PENDING never has a run without finished_at/outcome."""
    torn = _query(
        workdir,
        "SELECT i.route, i.status FROM incidents i JOIN pipeline_runs r ON r.incident_id = i.incident_id "
        "WHERE (r.finished_at IS NULL OR r.outcome IS NULL) AND i.status != 'PENDING'",
    )
    assert torn == [], f"terminal incident with an unfinished run: {torn}"


def _completed_outcomes(workdir: Path) -> list[str]:
    rows = [r[0] for r in _query(workdir, "SELECT outcome FROM pipeline_runs")]
    assert None not in rows, rows
    return sorted(o for o in rows if o != "interrupted")


def test_kill_during_llm_call_then_restart_twice(tmp_path):
    workdir = _workdir(tmp_path)
    log = workdir / "events.jsonl"
    proc = _start(workdir, "hang_llm")
    try:
        _append(log, _event("/a", 0))
        _wait(lambda: _llm_calls(workdir) == 1, what="LLM call in flight for /a")
        _append(log, _event("/b", 5))  # queued behind the in-flight call: the audit's lost incident
        size = log.stat().st_size
        _wait(lambda: _statuses(workdir).get("/b") == "PENDING"
              and _query(workdir, "SELECT offset FROM watcher_state")[0][0] == size, what="/b persisted")
    finally:
        _kill9(proc)

    assert _statuses(workdir) == {"/a": "PENDING", "/b": "PENDING"}
    assert _query(workdir, "SELECT COUNT(*) FROM pipeline_runs WHERE finished_at IS NULL")[0][0] == 1

    final = {"/a": "NEEDS_ATTENTION", "/b": "NEEDS_ATTENTION"}
    proc = _start(workdir, "ok")  # restart 1
    try:
        _wait(lambda: _settled(workdir, final), what="recovery settled (final statuses, no unfinished runs)")
    finally:
        _kill9(proc)
    _assert_consistent(workdir)
    assert _completed_outcomes(workdir) == ["needs_attention", "needs_attention"]  # 'interrupted' runs tolerated
    assert _query(workdir, "SELECT COUNT(*) FROM pipeline_runs WHERE outcome = 'interrupted'")[0][0] >= 1
    diag_counts = _query(workdir, "SELECT incident_id, COUNT(*) FROM diagnoses GROUP BY incident_id")
    assert [c for _, c in diag_counts] == [1, 1]
    assert _llm_calls(workdir) == 3  # 1 interrupted + 1 per incident on restart

    proc = _start(workdir, "ok")  # restart 2: nothing left to do, nothing redone
    try:
        time.sleep(2.0)
    finally:
        _kill9(proc)
    _assert_consistent(workdir)
    assert _statuses(workdir) == final
    assert _completed_outcomes(workdir) == ["needs_attention", "needs_attention"]
    assert _query(workdir, "SELECT COUNT(*) FROM diagnoses")[0][0] == 2
    assert _llm_calls(workdir) == 3


def test_kill_between_detection_and_persistence(tmp_path):
    workdir = _workdir(tmp_path)
    log = workdir / "events.jsonl"
    proc = _start(workdir, "hang_persist")
    try:
        _append(log, _event("/a", 0))
        _wait(lambda: (workdir / "persist_reached").exists(), what="detection reached persistence")
        time.sleep(0.5)  # give a (wrong) early offset save the chance to happen
    finally:
        _kill9(proc)
    saved = _query(workdir, "SELECT offset FROM watcher_state")
    assert saved and saved[0][0] < log.stat().st_size  # offset not advanced past the unpersisted event
    assert _statuses(workdir) == {}

    proc = _start(workdir, "ok")
    try:
        _wait(lambda: _settled(workdir, {"/a": "NEEDS_ATTENTION"}), what="event re-read after restart")
    finally:
        _kill9(proc)
    _assert_consistent(workdir)
    assert _query(workdir, "SELECT COUNT(*) FROM incidents")[0][0] == 1
    assert _query(workdir, "SELECT COUNT(*) FROM diagnoses")[0][0] == 1


def test_kill_between_status_update_and_run_finish_recovers_to_one_consistent_state(tmp_path):
    """Fault injection inside the final transaction (HEALING_FAULT_POINT, see service/faults.py)."""
    workdir = _workdir(tmp_path)
    log = workdir / "events.jsonl"
    proc = _start(workdir, "ok", fault="between_status_and_run_finish")
    _append(log, _event("/a", 0))
    proc.wait(timeout=60)  # the child SIGKILLs itself at the fault point
    assert proc.returncode == -signal.SIGKILL
    # Neither half of the final transaction landed: still PENDING, run still open, diagnosis saved.
    assert _statuses(workdir) == {"/a": "PENDING"}
    assert _query(workdir, "SELECT COUNT(*) FROM pipeline_runs WHERE finished_at IS NULL")[0][0] == 1
    assert _query(workdir, "SELECT COUNT(*) FROM diagnoses")[0][0] == 1
    _assert_consistent(workdir)

    for _ in range(2):  # recover, then restart once more: exactly one consistent final state
        proc = _start(workdir, "ok")
        try:
            _wait(lambda: _settled(workdir, {"/a": "NEEDS_ATTENTION"}), what="recovery settled")
            time.sleep(1.0)
        finally:
            _kill9(proc)
        _assert_consistent(workdir)
        assert sorted(r[0] for r in _query(workdir, "SELECT outcome FROM pipeline_runs")) == [
            "interrupted", "needs_attention",
        ]
        assert _query(workdir, "SELECT COUNT(*) FROM diagnoses")[0][0] == 1
        assert _llm_calls(workdir) == 1  # the saved diagnosis was reused, not paid for again


def _repo(tmp_path: Path) -> KnowledgeRepository:
    engine = create_db_engine(tmp_path / "unit.db")
    init_db(engine)
    return KnowledgeRepository(create_session_factory(engine))


def _incident() -> Incident:
    return Incident(route="/x", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH, signature="sig-x")


def test_recovery_reuses_a_diagnosis_saved_before_the_crash(tmp_path):
    repo = _repo(tmp_path)
    inc = _incident()
    repo.upsert_incident(inc)
    repo.start_run(inc.incident_id)  # crashed mid-run, after the (paid) LLM diagnosis was stored
    repo.save_diagnosis(Diagnosis(incident_id=inc.incident_id, root_cause="saved", confidence=0.4,
                                  reasoning="r", provider_used="gemini"))
    provider = FakeProvider([NO_PATCH])
    pipeline = Pipeline(repo, DiagnosisService([provider], project_root=tmp_path), tmp_path,
                        config=PipelineConfig(signature_cooldown_seconds=0))

    pending = pipeline.recover()
    assert [p.incident_id for p in pending] == [inc.incident_id]
    assert pipeline.handle_incident(pending[0], skip_upsert=True) == "needs_attention"
    assert provider.prompts == []  # no second LLM call
    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle["diagnosis"].root_cause == "saved"
    assert _count(tmp_path, "diagnoses") == 1
    assert pipeline.recover() == []  # idempotent: nothing left


def test_deliberate_rerun_still_gets_a_fresh_diagnosis(tmp_path):
    repo = _repo(tmp_path)
    inc = _incident()
    provider = FakeProvider([NO_PATCH, NO_PATCH])
    pipeline = Pipeline(repo, DiagnosisService([provider], project_root=tmp_path), tmp_path,
                        config=PipelineConfig(signature_cooldown_seconds=0))
    assert pipeline.handle_incident(inc) == "needs_attention"
    repo.set_status(inc.incident_id, IncidentStatus.PENDING)  # the /rerun endpoint
    assert pipeline.handle_incident(inc, skip_upsert=True) == "needs_attention"
    assert len(provider.prompts) == 2
    assert _count(tmp_path, "diagnoses") == 2


def _count(tmp_path: Path, table: str) -> int:
    con = sqlite3.connect(tmp_path / "unit.db")
    try:
        return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        con.close()
