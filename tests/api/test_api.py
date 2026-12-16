import hashlib
import json
from pathlib import Path
import secrets
import time

from fastapi.testclient import TestClient
import pytest

from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.main import create_app
from service.pipeline import PipelineConfig

TEST_KEY = secrets.token_urlsafe(32)  # random per run: fixed keys are rejected as placeholders


def _hash_dir(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


def _make_target_repo(tmp_path: Path) -> Path:
    target = tmp_path / "target_app"
    (target / "tests").mkdir(parents=True)
    (target / "app.py").write_text("def divide(a, b):\n    return a / b\n", encoding="utf-8")
    (target / "tests" / "test_app.py").write_text(
        "from app import divide\n\ndef test_div():\n    assert divide(1, 0) is None\n",
        encoding="utf-8",
    )
    return target


def test_startup_refuses_without_or_short_api_key(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", "")
    app = create_app(db_path=tmp_path / "k1.db", enable_watcher=False)
    with pytest.raises(RuntimeError, match="SERVICE_API_KEY"):
        with TestClient(app):
            pass

    monkeypatch.setenv("SERVICE_API_KEY", "short")
    app2 = create_app(db_path=tmp_path / "k2.db", enable_watcher=False)
    with pytest.raises(RuntimeError, match="SERVICE_API_KEY"):
        with TestClient(app2):
            pass


def test_api_auth_review_stats_rerun_and_target_repo_untouched(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    target = _make_target_repo(tmp_path)
    before_hashes = _hash_dir(target)

    valid_json = json.dumps(
        {
            "root_cause": "Zero division",
            "reasoning": "b can be 0",
            "confidence": 0.9,
            "proposed_patch": {
                "function_name": "divide",
                "corrected_function": "def divide(a, b):\n    if b == 0:\n        return None\n    return a / b",
            },
            "regression_test": None,
        }
    )
    no_patch_json = json.dumps(
        {
            "root_cause": "No patch",
            "reasoning": "none",
            "confidence": 0.1,
            "proposed_patch": None,
            "regression_test": None,
        }
    )

    diag_svc = DiagnosisService(
        [FakeProvider([valid_json, no_patch_json, valid_json])],
        project_root=target,
    )
    app = create_app(
        db_path=tmp_path / "api.db",
        target_repo_path=target,
        proposals_dir=tmp_path / "proposals",  # never the developer's checkout
        diagnosis_service=diag_svc,
        pipeline_config=PipelineConfig(signature_cooldown_seconds=0),
        enable_watcher=False,
    )

    with TestClient(app) as client:
        # /health is open.
        assert client.get("/health").status_code == 200

        # Protected endpoints reject missing or wrong key.
        assert client.get("/incidents").status_code == 401
        assert client.get("/incidents", headers={"X-API-Key": "wrong"}).status_code == 401

        headers = {"X-API-Key": TEST_KEY}
        assert client.get("/incidents", headers=headers).status_code == 200

        # Seed an incident through the pipeline -> PENDING_APPROVAL.
        inc1 = Incident(
            route="/div",
            anomaly_type=AnomalyType.STATIC_SCAN,
            severity=Severity.HIGH,
            bug_category=BugCategory.VALIDATION,
            signature="sig-1",
            evidence=[{"file": "app.py", "line": 2, "function": "divide"}],
        )
        assert app.state.pipeline.handle_incident(inc1) == "ready_for_review"

        # Approve succeeds and records a ReviewRow; subsequent reject conflicts (409).
        r_app = client.post(f"/incidents/{inc1.incident_id}/approve", json={"reviewer": "alice"}, headers=headers)
        assert r_app.status_code == 200
        assert r_app.json()["incident"]["status"] == "APPROVED"

        r_rej_conflict = client.post(
            f"/incidents/{inc1.incident_id}/reject",
            json={"reason": "too late"},
            headers=headers,
        )
        assert r_rej_conflict.status_code == 409

        # Seed second incident -> NEEDS_ATTENTION.
        inc2 = Incident(
            route="/div2",
            anomaly_type=AnomalyType.STATIC_SCAN,
            severity=Severity.MEDIUM,
            bug_category=BugCategory.UNKNOWN,
            signature="sig-2",
            evidence=[{"file": "app.py", "line": 2, "function": "divide"}],
        )
        assert app.state.pipeline.handle_incident(inc2) == "needs_attention"

        # Reject without reason -> 422.
        assert client.post(f"/incidents/{inc2.incident_id}/reject", json={}, headers=headers).status_code == 422

        # Rerun works from NEEDS_ATTENTION (and conflicts on APPROVED inc1).
        assert client.post(f"/incidents/{inc1.incident_id}/rerun", headers=headers).status_code == 409
        r_rerun = client.post(f"/incidents/{inc2.incident_id}/rerun", headers=headers)
        assert r_rerun.status_code == 200
        assert r_rerun.json()["queued"] is True

        # Wait briefly for worker to process the rerun.
        for _ in range(30):
            b = client.get(f"/incidents/{inc2.incident_id}", headers=headers).json()
            if b["incident"]["status"] == IncidentStatus.PENDING_APPROVAL.value:
                break
            time.sleep(0.1)
        assert b["incident"]["status"] == IncidentStatus.PENDING_APPROVAL.value

        # /stats reflects counts.
        stats = client.get("/stats", headers=headers).json()
        assert stats["total_llm_diagnosed"] >= 2
        assert stats["approval_rate"] == 1.0

    # Target repo must remain byte-for-byte untouched after approve.
    assert _hash_dir(target) == before_hashes
