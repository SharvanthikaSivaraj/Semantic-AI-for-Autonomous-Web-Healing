"""Timestamps: timezone-aware clock, unchanged stored format, old data still loads. TestSummary isn't a test."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import warnings

from agent.schema import AppEvent, utc_timestamp
from service.detection.baseline import parse_event_time
from service.detection.incident import AnomalyType, Incident, Severity
from service.diagnosis.schema import Diagnosis
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.repository import KnowledgeRepository

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
# The stored format: naive ISO-8601 UTC, no offset, microseconds optional (exactly what utcnow() gave).
STORED_FORMAT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{6})?$")
OLD_EVENT_LINE = (
    '{"event_id":"b12a0ffe-85a6-40e1-9e42-1e3daa186ded","timestamp":"2026-12-16T09:08:18.816922",'
    '"route":"/report","method":"GET","status_code":200,"latency_ms":1.25,"exception_type":null,'
    '"exception_message":null,"stack_trace":null,"request_meta":{}}'
)


def _new_models():
    ev = AppEvent(route="/x", method="GET", status_code=200, latency_ms=1.0)
    inc = Incident(route="/x", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH, signature="s")
    diag = Diagnosis(incident_id=inc.incident_id, root_cause="r", confidence=0.5, reasoning="r", provider_used="x")
    return ev.timestamp, inc.created_at, diag.created_at


def test_default_timestamps_emit_no_deprecation_warning():
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        _new_models()
        utc_timestamp()


def test_default_timestamps_keep_the_stored_format_and_are_utc():
    before = datetime.now(timezone.utc)
    stamps = _new_models()
    after = datetime.now(timezone.utc)
    for ts in stamps:
        assert STORED_FORMAT.match(ts), ts  # no "+00:00": same shape as every existing row
        assert before - timedelta(seconds=1) <= parse_event_time(ts) <= after + timedelta(seconds=1)


def test_old_format_data_still_loads_and_compares():
    ev = AppEvent.model_validate_json(OLD_EVENT_LINE)
    assert ev.timestamp == "2026-12-16T09:08:18.816922"
    old_inc = Incident.model_validate(json.loads(Incident(
        route="/x", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH, signature="s",
        created_at="2026-12-16T09:08:18",  # utcnow() with zero microseconds
    ).model_dump_json()))
    assert old_inc.created_at == "2026-12-16T09:08:18"
    # naive, "+00:00" and "Z" spellings of one instant are equal; new stamps sort after old ones
    same = ["2026-12-16T09:08:18.816922", "2026-12-16T09:08:18.816922+00:00", "2026-12-16T09:08:18.816922Z"]
    assert len({parse_event_time(t) for t in same}) == 1
    assert parse_event_time(utc_timestamp()) > parse_event_time(same[0])


def test_repository_mixes_old_and_new_rows(tmp_path):
    engine = create_db_engine(tmp_path / "t.db")
    init_db(engine)
    repo = KnowledgeRepository(create_session_factory(engine))
    old = Incident(route="/x", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH, signature="sig-1",
                   created_at=(datetime.now(timezone.utc) - timedelta(days=2)).replace(tzinfo=None).isoformat())
    new = Incident(route="/y", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH, signature="sig-2")
    repo.upsert_incident(old)
    repo.upsert_incident(new)
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    assert repo.count_recent_incidents(hour_ago) == 1  # string comparison against an aware cutoff still works
    assert repo.latest_seen_for_signature("sig-2") == new.created_at
    assert [r.signature for r in repo.list_incidents()] == ["sig-2", "sig-1"]  # newest first


def test_test_summary_is_not_collected_by_pytest(tmp_path):
    (tmp_path / "test_uses_summary.py").write_text(
        "from service.resolution.schema import TestSummary\n\ndef test_x():\n    assert TestSummary().passed == 0\n"
    )
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-W", "error::pytest.PytestCollectionWarning",
         str(tmp_path / "test_uses_summary.py")],
        cwd=str(tmp_path), env={"PYTHONPATH": str(REPO_ROOT), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "1 passed" in proc.stdout and "PytestCollectionWarning" not in proc.stdout + proc.stderr
