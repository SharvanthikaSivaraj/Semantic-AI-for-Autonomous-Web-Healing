"""Verification must fail loudly (status 'error' + actionable message), never silently 'unverified'."""
import logging
from pathlib import Path
import secrets

from fastapi.testclient import TestClient

from service.detection.incident import AnomalyType, Incident, Severity
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.resolution.schema import TestSummary
from service.resolution.test_runner import SubprocessRunner, TestRunner
from service.resolution.verifier import check_runner_environment, verify

TEST_KEY = secrets.token_urlsafe(32)  # random per run: fixed keys are rejected as placeholders


class StubRunner(TestRunner):
    isolation = "process-only"

    def __init__(self, ok: bool, detail: str):
        self._ok, self._detail = ok, detail
        self.ran_tests = False

    def check_imports(self, path, modules):
        return self._ok, self._detail

    def run(self, path, targets=None, timeout=120.0):
        self.ran_tests = True
        return TestSummary()


def _repo(tmp_path: Path, app_src: str) -> tuple[Path, Incident, Diagnosis]:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text(app_src)
    (repo / "tests" / "test_app.py").write_text("def test_ok():\n    assert True\n")
    inc = Incident(
        route="/x", anomaly_type=AnomalyType.STATIC_SCAN, severity=Severity.HIGH, signature="s",
        evidence=[{"file": str(repo / "app.py"), "line": app_src.splitlines().index("def f():") + 1, "function": "f"}],
    )
    diag = Diagnosis(
        incident_id=inc.incident_id, root_cause="r", confidence=1.0, reasoning="r", provider_used="fake",
        proposed_patch=ProposedPatch(function_name="f", corrected_function="def f():\n    return 2"),
    )
    return repo, inc, diag


APP_USING_AGENT = "from agent import attach\n\ndef f():\n    return 1\n"


def test_missing_agent_gives_error_with_install_hint_not_unverified(tmp_path):
    repo, inc, diag = _repo(tmp_path, APP_USING_AGENT)
    runner = StubRunner(False, "ModuleNotFoundError: No module named 'agent'")
    report = verify(repo, inc, diag, runner=runner)
    assert report.status == "error"
    assert "pip install -e ." in " ".join(report.warnings)
    assert any(c.name == "preflight" and not c.ok for c in report.checks)
    assert runner.ran_tests is False
    assert report.isolation == "process-only"


def test_target_app_import_failure_gives_error(tmp_path):
    repo, inc, diag = _repo(tmp_path, "import definitely_missing_dep_xyz\n\ndef f():\n    return 1\n")
    report = verify(repo, inc, diag, runner=SubprocessRunner())  # real subprocess import check
    assert report.status == "error"
    assert "definitely_missing_dep_xyz" in " ".join(report.warnings)
    assert "cannot be imported" in " ".join(report.warnings)


def test_infrastructure_failure_in_preflight_gives_error(tmp_path):
    class Boom(StubRunner):
        def check_imports(self, path, modules):
            raise RuntimeError("docker exploded")

    repo, inc, diag = _repo(tmp_path, "def f():\n    return 1\n")
    report = verify(repo, inc, diag, runner=Boom(True, ""))
    assert report.status == "error" and "docker exploded" in " ".join(report.warnings)


def test_healthy_environment_passes_preflight(tmp_path):
    repo, inc, diag = _repo(tmp_path, APP_USING_AGENT)
    report = verify(repo, inc, diag, runner=SubprocessRunner())
    assert report.status != "error"


def test_check_runner_environment_modes(monkeypatch):
    assert check_runner_environment(SubprocessRunner()) is None
    msg = check_runner_environment(StubRunner(False, "No module named 'agent'"))
    assert msg and "pip install -e ." in msg
    monkeypatch.delenv("RUNNER", raising=False)  # auto
    monkeypatch.delenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER")
    monkeypatch.setattr("service.resolution.test_runner.docker_usable", lambda: False)
    assert "ALLOW_UNSAFE_SUBPROCESS_RUNNER" in (check_runner_environment() or "")


def test_benchmark_aborts_on_failed_preflight(monkeypatch, capsys):
    import benchmark.run as bench

    monkeypatch.setattr(bench, "check_runner_environment", lambda: "Run: pip install -e .")
    assert bench.main(["--offline", "--cases", "err_01"]) == 2
    assert "pip install -e ." in capsys.readouterr().err


def test_service_startup_warns_and_exposes_problem_in_health(tmp_path, monkeypatch, caplog):
    import service.main as svc

    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    monkeypatch.setattr(svc, "check_runner_environment", lambda: "Run: pip install -e .")
    app = svc.create_app(db_path=tmp_path / "k.db", enable_watcher=False)
    with caplog.at_level(logging.WARNING):
        with TestClient(app) as client:
            body = client.get("/health").json()
            assert client.get("/diagnostics").status_code == 401
            diag = client.get("/diagnostics", headers={"X-API-Key": TEST_KEY}).json()
    assert body["status"] == "ok"
    assert body["verification_ready"] is False
    assert "runner_preflight_failed" in body["warnings"]
    assert "pip install" not in str(body)  # details are not public
    assert "pip install -e ." in diag["runner_problem"]
    assert any("Verification environment problem" in r.message for r in caplog.records)
    assert TEST_KEY not in str(body) and TEST_KEY not in str(diag)
