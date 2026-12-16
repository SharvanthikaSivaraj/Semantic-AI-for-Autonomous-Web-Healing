import hashlib
import json
from pathlib import Path
import shutil

from git import Repo
import pytest

from service.detection.incident import AnomalyType, BugCategory, Incident, Severity
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.resolution.verifier import VerifierConfig, verify

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _init_tiny_git_repo(tmp_path: Path, app_src: str, test_src: str) -> Path:
    repo_dir = tmp_path / "repo"
    (repo_dir / "tests").mkdir(parents=True)
    (repo_dir / "app.py").write_text(app_src, encoding="utf-8")
    (repo_dir / "tests" / "test_app.py").write_text(test_src, encoding="utf-8")

    repo = Repo.init(repo_dir)
    repo.config_writer().set_value("user", "name", "Test").release()
    repo.config_writer().set_value("user", "email", "test@example.com").release()
    repo.index.add(["app.py", "tests/test_app.py"])
    repo.index.commit("initial commit")
    return repo_dir


def _hash_tree(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if ".git" in p.parts or "__pycache__" in p.parts or not p.is_file():
            continue
        hashes[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


def _make_incident(file_path: Path, line: int, func: str, route: str = "/divide") -> Incident:
    return Incident(
        route=route,
        anomaly_type=AnomalyType.STATIC_SCAN,
        severity=Severity.HIGH,
        bug_category=BugCategory.VALIDATION,
        signature=f"static|test|{file_path}:{line}",
        evidence=[{"file": str(file_path), "line": line, "function": func}],
    )


def _make_diagnosis(inc: Incident, func_name: str, corrected: str, reg_test: str | None = None) -> Diagnosis:
    return Diagnosis(
        incident_id=inc.incident_id,
        root_cause="Test diagnosis",
        confidence=0.9,
        proposed_patch=ProposedPatch(function_name=func_name, corrected_function=corrected),
        reasoning="Test reasoning",
        provider_used="fake",
        regression_test=reg_test,
    )


def test_good_patch_verified_and_repo_unchanged_and_cleaned_up(tmp_path: Path):
    app_src = (
        "def divide(a, b):\n"
        "    return a / b\n\n"
        "def add(a, b):\n"
        "    return a + b\n"
    )
    test_src = (
        "from app import add, divide\n\n"
        "def test_divide_by_zero():\n"
        "    assert divide(1, 0) is None\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 5\n"
    )
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)
    before_hashes = _hash_tree(repo_dir)

    inc = _make_incident(repo_dir / "app.py", 2, "divide")
    diag = _make_diagnosis(
        inc,
        "divide",
        "def divide(a, b):\n    if b == 0:\n        return None\n    return a / b",
    )

    report = verify(repo_dir, inc, diag)
    assert report.status == "verified"
    assert "tests.test_app::test_divide_by_zero" in report.fixed_existing_tests
    assert report.new_failures == []
    assert "+    if b == 0:" in report.diff

    # Original repo byte-for-byte unchanged and temporary branch count unchanged.
    assert _hash_tree(repo_dir) == before_hashes
    repo = Repo(repo_dir)
    assert len(repo.branches) == 1


def test_noop_patch_is_unverified(tmp_path: Path):
    app_src = "def greet():\n    return 'hi'\n"
    test_src = "from app import greet\n\ndef test_greet():\n    assert greet() == 'hi'\n"
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)

    inc = _make_incident(repo_dir / "app.py", 2, "greet")
    diag = _make_diagnosis(inc, "greet", "def greet():\n    # comment only\n    return 'hi'")

    report = verify(repo_dir, inc, diag)
    assert report.status == "unverified"
    assert report.new_failures == []
    assert report.fixed_existing_tests == []


def test_patch_breaking_passing_test_is_failed(tmp_path: Path):
    app_src = "def greet():\n    return 'hi'\n"
    test_src = "from app import greet\n\ndef test_greet():\n    assert greet() == 'hi'\n"
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)

    inc = _make_incident(repo_dir / "app.py", 2, "greet")
    diag = _make_diagnosis(inc, "greet", "def greet():\n    return 'bye'")

    report = verify(repo_dir, inc, diag)
    assert report.status == "failed"
    assert "tests.test_app::test_greet" in report.new_failures


def test_rejected_patches_syntax_scope_and_denylist(tmp_path: Path):
    app_src = "def f1():\n    return 1\n\ndef f2():\n    return 2\n"
    test_src = "from app import f1\n\ndef test_f1():\n    assert f1() == 1\n"
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)

    inc = _make_incident(repo_dir / "app.py", 2, "f1")

    # 1. Syntax error
    r_syn = verify(repo_dir, inc, _make_diagnosis(inc, "f1", "def f1(:\n    return 1"))
    assert r_syn.status == "rejected"

    # 2. Editing a different function (by passing wrong function_name or modifying f2)
    r_scope = verify(
        repo_dir,
        inc,
        _make_diagnosis(inc, "f1", "def f1():\n    return 1\n\ndef f2():\n    return 999"),
    )
    assert r_scope.status == "rejected"

    # 3. os.system in patch
    r_deny = verify(
        repo_dir,
        inc,
        _make_diagnosis(inc, "f1", "def f1():\n    import os\n    os.system('echo hi')\n    return 1"),
    )
    assert r_deny.status == "rejected"


def test_stale_source_returns_stale(tmp_path: Path, monkeypatch):
    from service.diagnosis.code_locator import locate as real_locate

    app_src = "def f1():\n    return 1\n"
    test_src = "from app import f1\n\ndef test_f1():\n    assert f1() == 1\n"
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)

    inc = _make_incident(repo_dir / "app.py", 2, "f1")
    diag = _make_diagnosis(inc, "f1", "def f1():\n    return 2")

    # Capture old CodeContext before the file changes on disk.
    old_ctx = real_locate(inc, repo_dir)
    (repo_dir / "app.py").write_text("def f1():\n    return 42\n", encoding="utf-8")
    monkeypatch.setattr("service.resolution.verifier.locate", lambda _inc, _root: old_ctx)

    report = verify(repo_dir, inc, diag)
    assert report.status == "stale"


def test_regression_test_passing_before_patch_is_invalid(tmp_path: Path):
    app_src = "def f1():\n    return 1\n"
    test_src = "from app import f1\n\ndef test_f1():\n    assert f1() == 1\n"
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)

    inc = _make_incident(repo_dir / "app.py", 2, "f1")
    diag = _make_diagnosis(
        inc,
        "f1",
        "def f1():\n    return 1  # unchanged logic",
        reg_test="from app import f1\n\ndef test_reg():\n    assert f1() == 1\n",
    )

    report = verify(repo_dir, inc, diag)
    assert report.regression_test_valid is False
    assert report.regression_red_to_green is False
    assert report.status == "unverified"


def test_infinite_loop_killed_by_timeout(tmp_path: Path):
    app_src = "def f1():\n    return 1\n"
    test_src = "from app import f1\n\ndef test_f1():\n    assert f1() == 1\n"
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)

    inc = _make_incident(repo_dir / "app.py", 2, "f1")
    diag = _make_diagnosis(inc, "f1", "def f1():\n    while True:\n        pass")

    report = verify(repo_dir, inc, diag, config=VerifierConfig(test_timeout=1.5))
    assert report.status == "failed"
    assert report.post_tests is not None
    assert report.post_tests.timed_out is True


def test_env_scrubbing_hides_api_keys(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "secret-gemini-key-for-test")
    app_src = "def f1():\n    return 1\n"
    test_src = (
        "import os\n"
        "from app import f1\n\n"
        "def test_no_secrets():\n"
        "    assert 'GEMINI_API_KEY' not in os.environ\n"
        "    assert f1() == 1\n"
    )
    repo_dir = _init_tiny_git_repo(tmp_path, app_src, test_src)
    inc = _make_incident(repo_dir / "app.py", 2, "f1")
    diag = _make_diagnosis(inc, "f1", "def f1():\n    return 1")

    report = verify(repo_dir, inc, diag)
    assert report.status == "unverified"
    assert report.post_tests is not None
    assert report.post_tests.passed == 1
    assert report.post_tests.failed == 0


def _copy_demo_repo(tmp_path: Path) -> Path:
    repo_dir = tmp_path / "demo_repo"
    shutil.copytree(
        REPO_ROOT / "demo_app",
        repo_dir / "demo_app",
        ignore=shutil.ignore_patterns("__pycache__", "*.db"),
    )
    shutil.copytree(
        REPO_ROOT / "agent",
        repo_dir / "agent",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    repo = Repo.init(repo_dir)
    repo.config_writer().set_value("user", "name", "Test").release()
    repo.config_writer().set_value("user", "email", "test@example.com").release()
    repo.index.add(["demo_app", "agent"])
    repo.index.commit("demo snapshot")
    return repo_dir


@pytest.mark.slow
def test_golden_patches_and_negative_controls(tmp_path: Path):
    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text(encoding="utf-8")
    )
    repo_dir = _copy_demo_repo(tmp_path)
    cfg = VerifierConfig(test_targets=["demo_app/tests/test_routes.py"])

    for bug_id, spec in fixtures["golden"].items():
        inc = Incident(
            route=spec["route"],
            anomaly_type=AnomalyType(spec["anomaly_type"]),
            severity=Severity.HIGH,
            bug_category=BugCategory(spec["bug_category"]),
            signature=f"golden|{bug_id}",
            evidence=[
                {
                    "file": spec["file"],
                    "line": spec["line"],
                    "function": spec["function_name"],
                }
            ],
        )
        diag = _make_diagnosis(
            inc,
            spec["function_name"],
            spec["corrected_function"],
            reg_test=spec["regression_test"],
        )
        report = verify(repo_dir, inc, diag, config=cfg)
        assert report.status == "verified", f"{bug_id} failed: {report}"

    for neg_name, spec in fixtures["negative_controls"].items():
        inc = Incident(
            route=spec["route"],
            anomaly_type=AnomalyType(spec["anomaly_type"]),
            severity=Severity.HIGH,
            bug_category=BugCategory(spec["bug_category"]),
            signature=f"neg|{neg_name}",
            evidence=[
                {
                    "file": spec["file"],
                    "line": spec["line"],
                    "function": spec["function_name"],
                }
            ],
        )
        diag = _make_diagnosis(
            inc,
            spec["function_name"],
            spec["corrected_function"],
            reg_test=spec["regression_test"],
        )
        report = verify(repo_dir, inc, diag, config=cfg)
        assert report.status != "verified", f"negative control {neg_name} unexpectedly verified!"
