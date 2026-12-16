"""Audit V2 blocker 3: a run that executed no tests must never produce `verified`."""
import secrets
import time
from pathlib import Path

from fastapi.testclient import TestClient

from service.detection.incident import AnomalyType, Incident, Severity
from service.detection.static_scan import scan_source
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.main import create_app
from service.resolution.schema import TestSummary
from service.resolution.test_runner import SubprocessRunner, TestRunner
from service.resolution.verifier import verify

APP = "def divide(a, b):\n    return a / b\n"
FIX = "def divide(a, b):\n    if b == 0:\n        return None\n    return a / b"
GOOD_TEST = "from app import divide\n\ndef test_div_zero():\n    assert divide(1, 0) is None\n"
REG_TEST = "from app import divide\n\ndef test_reg():\n    assert divide(4, 0) is None\n"


def _repo(tmp_path: Path, tests: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(APP)
    for rel, src in tests.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(src)
    return repo


def _case(repo: Path, reg_test: str | None = REG_TEST) -> tuple[Incident, Diagnosis]:
    inc = Incident(
        route="/divide", anomaly_type=AnomalyType.STATIC_SCAN, severity=Severity.HIGH, signature="s",
        evidence=[{"file": str(repo / "app.py"), "line": 2, "function": "divide"}],
    )
    diag = Diagnosis(
        incident_id=inc.incident_id, root_cause="r", confidence=0.9, reasoning="r", provider_used="fake",
        proposed_patch=ProposedPatch(function_name="divide", corrected_function=FIX), regression_test=reg_test,
    )
    return inc, diag


def test_zero_tests_collected_is_error_even_with_red_to_green_regression_test(tmp_path):
    # The audit's exact shape: a regression test goes red -> green, but the baseline ran nothing.
    repo = _repo(tmp_path, {"tests/test_app.py": "from app import divide  # no tests here\n"})
    inc, diag = _case(repo)
    report = verify(repo, inc, diag)
    assert report.status == "error"
    assert "collected 0 tests" in " ".join(report.warnings)
    assert "TEST_PATHS" in " ".join(report.warnings)


def test_collection_error_in_baseline_is_error(tmp_path):
    repo = _repo(tmp_path, {
        "tests/test_app.py": GOOD_TEST,
        "tests/test_broken.py": "import module_that_does_not_exist_xyz\n\ndef test_x():\n    pass\n",
    })
    inc, diag = _case(repo)
    report = verify(repo, inc, diag)
    assert report.status == "error"
    assert "collection error" in " ".join(report.warnings)
    assert report.pre_tests is not None and report.pre_tests.collection_errors == 1


def test_runner_crash_in_baseline_is_error(tmp_path):
    crash = "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"
    repo = _repo(tmp_path, {"tests/test_app.py": GOOD_TEST, "tests/conftest.py": crash})
    inc, diag = _case(repo)
    report = verify(repo, inc, diag)
    assert report.status == "error"
    assert "crashed" in " ".join(report.warnings)
    assert report.pre_tests is not None and report.pre_tests.crashed


def test_missing_configured_test_path_is_error(tmp_path, monkeypatch):
    repo = _repo(tmp_path, {"tests/test_app.py": GOOD_TEST})
    monkeypatch.setenv("TEST_PATHS", "no_such_dir")
    inc, diag = _case(repo)
    report = verify(repo, inc, diag)
    assert report.status == "error"
    assert "no_such_dir" in " ".join(report.warnings)


class _ScriptedRunner(TestRunner):
    isolation = "process-only"

    def __init__(self, summaries):
        self.summaries = list(summaries)

    def check_imports(self, path, modules):
        return True, "ok"

    def run(self, path, targets=None, timeout=120.0):
        return self.summaries.pop(0)


def test_invalid_post_patch_run_is_failed_not_verified(tmp_path):
    repo = _repo(tmp_path, {"tests/test_app.py": GOOD_TEST})
    inc, diag = _case(repo, reg_test=None)
    pre = TestSummary(failed=1, failed_ids=["tests.test_app::test_div_zero"], exit_code=1)
    for post in (
        TestSummary(exit_code=5),  # 0 collected
        TestSummary(errors=1, collection_errors=1, exit_code=2),
        TestSummary(errors=1, crashed=True, exit_code=-9),
    ):
        report = verify(repo, inc, diag, runner=_ScriptedRunner([pre, post]))
        assert report.status == "failed", post
        assert any("Post-patch test run is invalid" in w for w in report.warnings)


def test_run_problem_classification():
    from service.resolution.verifier import run_problem

    assert run_problem(TestSummary(passed=1, exit_code=0)) is None
    assert run_problem(TestSummary(failed=2, exit_code=1)) is None
    assert "0 tests" in run_problem(TestSummary(exit_code=5))
    assert "collection" in run_problem(TestSummary(errors=1, collection_errors=1, exit_code=2))
    assert "signal 9" in run_problem(TestSummary(crashed=True, exit_code=-9))


def test_runner_reports_validity_evidence(tmp_path):
    (tmp_path / "test_bad.py").write_text("import nope_xyz\n")
    s = SubprocessRunner().run(tmp_path, targets=["test_bad.py"], timeout=60)
    assert s.collection_errors == 1 and s.executed == 0 and not s.crashed
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "x.py").write_text("x = 1\n")
    s = SubprocessRunner().run(empty, timeout=60)
    assert s.executed == 0 and s.exit_code == 5


def test_excluded_dirs_are_not_collected(tmp_path, monkeypatch):
    broken = "import module_that_does_not_exist_xyz\n\ndef test_x():\n    pass\n"
    repo = _repo(tmp_path, {
        "tests/test_app.py": GOOD_TEST,
        "benchmark/cases/c1/test_oracle.py": broken,
        "audit/test_probe.py": broken,
        "docs/test_doc.py": broken,
        "proposals/abc/test_p.py": broken,
        "legacy/test_old.py": broken,
    })
    monkeypatch.setenv("TEST_PATHS", ".")  # collect from the root: excluded dirs must still be skipped
    monkeypatch.setenv("SCAN_EXCLUDE", "legacy")
    inc, diag = _case(repo, reg_test=None)
    report = verify(repo, inc, diag)
    assert report.status == "verified", report.warnings
    assert report.pre_tests is not None and report.pre_tests.collection_errors == 0


SMELL = "def handler(items):\n    return items[:len(items) - 1]\n"


def _scan_tree(root: Path) -> None:
    for rel in ("app.py", "benchmark/cases/c1/app.py", "audit/probe.py", "docs/snippet.py",
                "proposals/abc/fix.py", "legacy/old.py", "venv_inside/lib/mod.py"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(SMELL)
    (root / "venv_inside" / "pyvenv.cfg").write_text("home = /usr\n")
    (root / "latin1.py").write_bytes(b"x = '\xa4'\n")  # not UTF-8: must be skipped, not crash the scan


def test_excluded_dirs_are_not_scanned(tmp_path, monkeypatch):
    _scan_tree(tmp_path)
    monkeypatch.setenv("SCAN_EXCLUDE", "legacy")
    files = sorted(Path(i.evidence[0]["file"]).relative_to(tmp_path).as_posix() for i in scan_source([tmp_path]))
    assert files == ["app.py"]
    # An explicitly listed file is always scanned (benchmark harness scans case files directly).
    assert len(scan_source([tmp_path / "benchmark" / "cases" / "c1" / "app.py"])) == 1


def test_service_startup_scan_skips_excluded_dirs(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    _scan_tree(target)
    key = secrets.token_urlsafe(32)
    monkeypatch.setenv("SERVICE_API_KEY", key)
    monkeypatch.setenv("LOG_FILE_PATH", str(tmp_path / "events.jsonl"))
    monkeypatch.delenv("SCAN_EXCLUDE", raising=False)
    app = create_app(
        db_path=tmp_path / "k.db", target_repo_path=target, proposals_dir=tmp_path / "props",
        diagnosis_service=DiagnosisService([FakeProvider([], available=False)], project_root=target),
    )
    with TestClient(app) as client:
        time.sleep(1.0)
        rows = client.get("/incidents", headers={"X-API-Key": key}).json()
    files = sorted(r["evidence"][0]["file"] for r in rows)
    assert len(files) == 2, files  # app.py and legacy/old.py (legacy is not excluded by default)
    assert not any(part in f for f in files for part in ("benchmark", "audit", "docs", "proposals", "venv_inside"))
