import json
from pathlib import Path
import secrets

from fastapi.testclient import TestClient

from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.diagnosis.schema import Diagnosis
from service.main import create_app
from service.resolution.schema import VerificationReport

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TEST_KEY = secrets.token_urlsafe(32)  # random per run: fixed keys are rejected as placeholders


def test_demo_mode_blocks_mutations_redacts_public_and_rate_limits(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    app = create_app(
        db_path=tmp_path / "demo.db",
        target_repo_path=tmp_path,
        proposals_dir=tmp_path / "proposals",
        enable_watcher=False,
        demo_mode=True,
        public_rate_limit_per_min=5,
    )

    with TestClient(app) as client:
        headers = {"X-API-Key": TEST_KEY}

        # Plant an incident with sensitive markers in evidence and root_cause.
        inc = Incident(
            route="/orders",
            anomaly_type=AnomalyType.NEW_EXCEPTION,
            severity=Severity.HIGH,
            bug_category=BugCategory.NULL_HANDLING,
            signature="/orders|AttributeError|main.py:1",
            evidence=[{"stack_trace": "SECRET_TRACE_MARKER", "secret": TEST_KEY}],
        )
        app.state.repo.upsert_incident(inc)
        diag = Diagnosis(
            incident_id=inc.incident_id,
            root_cause=f"Root cause leaking {TEST_KEY}",
            confidence=0.8,
            reasoning="r",
            provider_used="fake",
        )
        app.state.repo.save_diagnosis(diag)
        app.state.repo.save_verification(
            VerificationReport(
                incident_id=inc.incident_id,
                diagnosis_id=diag.diagnosis_id,
                status="verified",
                diff="--- a/app.py\n+++ b/app.py\n",
            )
        )
        app.state.repo.set_status(inc.incident_id, IncidentStatus.PENDING_APPROVAL)

        # Mutating endpoints return 403 in DEMO_MODE.
        assert client.post(f"/incidents/{inc.incident_id}/approve", json={}, headers=headers).status_code == 403
        assert client.post(f"/incidents/{inc.incident_id}/reject", json={"reason": "nope"}, headers=headers).status_code == 403
        assert client.post(f"/incidents/{inc.incident_id}/outcome", json={"decision": "merged"}, headers=headers).status_code == 403
        assert client.post(f"/incidents/{inc.incident_id}/rerun", headers=headers).status_code == 403

        # Authenticated GET endpoints still require X-API-Key.
        assert client.get("/incidents").status_code == 401
        assert client.get("/incidents", headers=headers).status_code == 200

        # Public endpoints are open and leak no evidence, stack trace, or keys.
        pub_inc = client.get("/public/incidents")
        assert pub_inc.status_code == 200
        pub_text = json.dumps(pub_inc.json())
        assert "SECRET_TRACE_MARKER" not in pub_text
        assert TEST_KEY not in pub_text
        assert "evidence" not in pub_text

        assert client.get("/public/stats").status_code == 200

        # Public rate limit kicks in after 5 requests (we made 2 above, 3 more ok, 6th -> 429).
        assert client.get("/public/stats").status_code == 200
        assert client.get("/public/stats").status_code == 200
        assert client.get("/public/stats").status_code == 200
        assert client.get("/public/stats").status_code == 429


def test_ci_workflows_are_strictly_read_only():
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    yml_files = list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
    assert len(yml_files) >= 1

    forbidden = ["contents: write", "pull-requests: write", "git push", "GITHUB_TOKEN"]
    for wf in yml_files:
        text = wf.read_text(encoding="utf-8")
        assert "contents: read" in text
        for pat in forbidden:
            assert pat not in text, f"Forbidden {pat!r} found in {wf}"


def test_compose_file_enforces_read_only_target_and_hardening():
    compose = (REPO_ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    import re

    assert re.search(r":/target[^\s]*:ro", compose)
    assert "127.0.0.1:8000:8000" in compose
    assert "127.0.0.1:8100:8100" in compose
    assert "127.0.0.1:8501:8501" in compose
    assert "docker.sock" not in compose
    assert "cap_drop:" in compose
    assert "- ALL" in compose
    assert "no-new-privileges:true" in compose
    assert "GEMINI_API_KEY:" not in compose
    assert "SERVICE_API_KEY:" not in compose


def test_public_endpoints_are_404_unless_demo_mode(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    for demo, expected in ((False, 404), (True, 200)):
        app = create_app(db_path=tmp_path / f"pub{demo}.db", enable_watcher=False, demo_mode=demo)
        with TestClient(app) as client:
            assert client.get("/public/incidents").status_code == expected
            assert client.get("/public/stats").status_code == expected
            assert client.get("/health").status_code == 200


def _compose_blocks() -> dict[str, str]:
    import re

    text = (REPO_ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    body = text.split("\nservices:\n", 1)[1].split("\nvolumes:\n", 1)[0]
    parts = re.split(r"(?m)^  ([a-z-]+):\n", body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def test_compose_demo_and_service_work_on_read_only_root_as_non_root():
    blocks = _compose_blocks()
    assert set(blocks) == {"demo-app", "service", "dashboard"}
    for name, blk in blocks.items():
        assert "read_only: true" in blk and "user: appuser" in blk, name
        assert "healthcheck:" in blk, name
        assert 'PYTHONDONTWRITEBYTECODE: "1"' in blk, name
    demo, svc = blocks["demo-app"], blocks["service"]
    assert "DEMO_DB_PATH: /data/demo.db" in demo and "data:/data:rw" in demo  # writable paths on the volume
    assert "env_file" not in demo  # least privilege: no API keys in the demo app
    assert "DB_PATH: /data/knowledge.db" in svc and "PROPOSALS_DIR: /data/proposals" in svc
    assert 'ALLOW_UNSAFE_SUBPROCESS_RUNNER: "1"' in svc  # explicit, documented opt-in
    assert "../demo_app:/target/demo_app:ro" in svc
    assert "working_dir: /target" in demo and "TARGET_APP_PATH: /target" in svc  # trace paths match target


def test_demo_app_runs_with_db_on_writable_path_only(tmp_path):
    import os
    import shutil
    import subprocess
    import sys

    ro = tmp_path / "ro"
    shutil.copytree(REPO_ROOT / "demo_app", ro / "demo_app", ignore=shutil.ignore_patterns("*.db", "__pycache__"))
    data = tmp_path / "data"
    data.mkdir()
    for p in [*ro.rglob("*"), ro]:
        p.chmod(0o555 if p.is_dir() else 0o444)
    try:
        env = {
            "PATH": os.environ["PATH"], "PYTHONPATH": str(ro), "DEMO_DB_PATH": str(data / "demo.db"),
            "LOG_FILE_PATH": str(data / "events.jsonl"), "PYTHONDONTWRITEBYTECODE": "1",
        }
        proc = subprocess.run([sys.executable, "-c", "import demo_app.main"], cwd=ro, env=env, capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr[-400:]
        assert (data / "demo.db").exists()
    finally:
        for p in [ro, *ro.rglob("*")]:
            p.chmod(0o755)
