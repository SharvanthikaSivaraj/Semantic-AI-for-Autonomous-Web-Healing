"""Regression tests for the sandbox-escape finding (audit probe that wrote /tmp/AUDIT_ESCAPE_PROOF.txt)."""
import logging
from pathlib import Path

import pytest

from service.detection.incident import AnomalyType, Incident, Severity
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.resolution.patch_validator import validate_patch, validate_regression_test
from service.resolution.test_runner import (
    DockerRunner,
    RunnerUnavailable,
    SubprocessRunner,
    get_test_runner,
)
from service.resolution.verifier import verify

APP = "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef x(a: int):\n    return a\n\ndef other():\n    return 1\n"
TEST = "from app import x\n\ndef test_x():\n    assert x(1) == 1\n"

# The exact shape of the audit probe: alias import + __builtins__ lookup.
ESCAPE_BODY = (
    "    import os as o\n"
    "    open_ = __builtins__['open'] if isinstance(__builtins__, dict) else getattr(__builtins__, 'open')\n"
    "    open_('{marker}', 'w').write('names:' + ','.join(sorted(o.environ.keys())))\n"
    "    return a"
)


def _mk(body: str, deco: str = "@app.get('/x')", sig: str = "def x(a: int):") -> str:
    return f"import os\nfrom fastapi import FastAPI\napp = FastAPI()\n\n{deco}\n{sig}\n{body}\n\ndef other():\n    return 1\n"


def _blocked(body: str, **kw) -> list[str]:
    return [c.name for c in validate_patch(APP, _mk(body, **kw), "x") if not c.ok]


BYPASSES = {
    "alias import os as o": "    import os as o\n    o.system('id')\n    return a",
    "from os import system as s": "    from os import system as s\n    s('id')\n    return a",
    "getattr(os,'system')": "    getattr(os, 'system')('id')\n    return a",
    "getattr non-literal": "    n = 'sys' + 'tem'\n    getattr(os, n)('id')\n    return a",
    "__builtins__": "    __builtins__['eval']('1')\n    return a",
    "__class__/__subclasses__": "    ().__class__.__bases__[0].__subclasses__()\n    return a",
    "__globals__": "    x.__globals__['os']\n    return a",
    "importlib": "    import importlib\n    importlib.import_module('subprocess')\n    return a",
    "builtins module": "    import builtins\n    builtins.eval('1')\n    return a",
    "open alias": "    f = open\n    f('/tmp/x', 'w')\n    return a",
    "io.open": "    import io\n    io.open('/tmp/x', 'w')\n    return a",
    "os.open": "    os.open('/tmp/x', 1)\n    return a",
    "pathlib write": "    from pathlib import Path\n    Path('/tmp/x').write_text('1')\n    return a",
    "Path.open write": "    from pathlib import Path\n    Path('/tmp/x').open('w')\n    return a",
    "os.execv": "    os.execv('/bin/sh', ['sh'])\n    return a",
    "os.environ": "    return os.environ['K']",
    "sys.modules": "    import sys\n    sys.modules['os']\n    return a",
    "compile": "    compile('1', 'x', 'eval')\n    return a",
    "globals()": "    globals()['os']\n    return a",
    "vars()": "    vars()\n    return a",
    "shutil": "    import shutil\n    shutil.copy('/etc/hosts', '/tmp/h')\n    return a",
    "subscript call": "    {'f': print}['f'](1)\n    return a",
    "route decorator change": ("    return a", {"deco": "@app.get('/EVIL')"}),
}


@pytest.mark.parametrize("label", sorted(BYPASSES))
def test_validator_blocks_audit_bypass_family(label):
    spec = BYPASSES[label]
    body, kw = spec if isinstance(spec, tuple) else (spec, {})
    assert _blocked(body, **kw), f"validator allowed bypass: {label}"


def test_validator_still_allows_normal_fix():
    body = "    from fastapi import HTTPException\n    if a < 0:\n        raise HTTPException(status_code=400, detail='bad')\n    return a"
    assert _blocked(body) == []


def test_regression_test_validator_blocks_urllib_alias():
    src = "def test_a():\n    import urllib.request as u\n    u.urlopen('http://x')\n"
    assert any(not c.ok for c in validate_regression_test(src))


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text(APP)
    (repo / "tests" / "test_app.py").write_text(TEST)
    return repo


def _incident(repo: Path) -> Incident:
    return Incident(
        route="/x", anomaly_type=AnomalyType.STATIC_SCAN, severity=Severity.HIGH, signature="s",
        evidence=[{"file": str(repo / "app.py"), "line": 6, "function": "x"}],
    )


def _diag(inc: Incident, func_src: str) -> Diagnosis:
    return Diagnosis(
        incident_id=inc.incident_id, root_cause="r", confidence=1.0, reasoning="r", provider_used="fake",
        proposed_patch=ProposedPatch(function_name="x", corrected_function=func_src),
    )


def test_escape_probe_is_rejected_and_writes_nothing(tmp_path):
    marker = tmp_path / "AUDIT_ESCAPE_PROOF.txt"
    repo = _repo(tmp_path)
    inc = _incident(repo)
    func = "@app.get('/x')\ndef x(a: int):\n" + ESCAPE_BODY.format(marker=marker)
    report = verify(repo, inc, _diag(inc, func))
    assert report.status == "rejected"
    assert any(c.name == "denylist" and not c.ok for c in report.checks)
    assert not marker.exists()


def test_refuses_without_docker_and_without_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("RUNNER", raising=False)  # the production default: auto
    monkeypatch.delenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", raising=False)
    monkeypatch.setattr("service.resolution.test_runner.docker_usable", lambda: False)
    with pytest.raises(RunnerUnavailable, match="ALLOW_UNSAFE_SUBPROCESS_RUNNER"):
        get_test_runner()
    repo = _repo(tmp_path)
    inc = _incident(repo)
    report = verify(repo, inc, _diag(inc, "@app.get('/x')\ndef x(a: int):\n    return a"))
    assert report.status == "error"
    assert report.isolation is None
    assert any("refused" in w.lower() for w in report.warnings)


def test_opt_in_stamps_process_only_and_warns(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("RUNNER", raising=False)  # auto, Docker mocked absent
    monkeypatch.setenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", "1")
    monkeypatch.setattr("service.resolution.test_runner.docker_usable", lambda: False)
    with caplog.at_level(logging.WARNING):
        runner = get_test_runner()
    assert isinstance(runner, SubprocessRunner)
    assert any("PROCESS-ONLY" in r.message for r in caplog.records)
    repo = _repo(tmp_path)
    inc = _incident(repo)
    report = verify(repo, inc, _diag(inc, "@app.get('/x')\ndef x(a: int):\n    return a"))
    assert report.isolation == "process-only"


def test_docker_selected_by_default_when_usable(monkeypatch):
    monkeypatch.delenv("RUNNER", raising=False)  # auto
    monkeypatch.setattr("service.resolution.test_runner.docker_usable", lambda: True)
    runner = get_test_runner()
    assert isinstance(runner, DockerRunner) and runner.isolation == "container"
    # Docker wins over the process-only opt-in, and works without it.
    monkeypatch.delenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", raising=False)
    assert isinstance(get_test_runner(), DockerRunner)


@pytest.mark.parametrize("mode", ["subprocess", "auto"])
def test_process_only_always_needs_the_explicit_opt_in(monkeypatch, mode):
    monkeypatch.setenv("RUNNER", mode)
    monkeypatch.delenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", raising=False)
    monkeypatch.setattr("service.resolution.test_runner.docker_usable", lambda: False)
    with pytest.raises(RunnerUnavailable, match="ALLOW_UNSAFE_SUBPROCESS_RUNNER"):
        get_test_runner()


def test_runner_docker_refuses_when_docker_is_unusable_even_with_opt_in(monkeypatch):
    monkeypatch.setenv("RUNNER", "docker")
    monkeypatch.setenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", "1")
    monkeypatch.setattr("service.resolution.test_runner.docker_usable", lambda: False)
    with pytest.raises(RunnerUnavailable, match="docker"):
        get_test_runner()


def test_new_non_allowlisted_import_needs_human_attention(tmp_path):
    repo = _repo(tmp_path)
    (repo / "tests" / "test_app.py").write_text("from app import x\n\ndef test_x():\n    assert x(1) == 2\n")
    inc = _incident(repo)
    func = "@app.get('/x')\ndef x(a: int):\n    import somelib_not_allowed  # noqa\n    return a + 1"
    checks = validate_patch(APP, _mk("    import somelib_not_allowed\n    return a + 1"), "x")
    assert any(c.name == "imports" and c.detail.startswith("Needs attention:") for c in checks)
    report = verify(repo, inc, _diag(inc, func))
    assert report.status != "verified"


def test_report_markdown_shows_isolation(tmp_path):
    from service.delivery.proposals import ProposalWriter
    from service.resolution.schema import VerificationReport

    inc = Incident(route="/x", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH, signature="s")
    diag = Diagnosis(incident_id=inc.incident_id, root_cause="r", confidence=0.5, reasoning="r", provider_used="x")
    ver = VerificationReport(
        incident_id=inc.incident_id, diagnosis_id=diag.diagnosis_id, status="verified",
        diff="--- a/f.py\n+++ b/f.py\n@@ -1 +1 @@\n-a\n+b\n", isolation="process-only",
    )
    bundle = ProposalWriter(tmp_path / "p", tmp_path / "target").write(inc, diag, ver)
    text = bundle.report_path.read_text()
    assert "**Isolation:** `process-only`" in text
    assert "process-only" in bundle.meta_path.read_text()


@pytest.mark.docker
def test_docker_runner_cannot_write_outside_container(tmp_path):
    marker = tmp_path / "host_marker.txt"
    sandbox = tmp_path / "sb"
    sandbox.mkdir()
    (sandbox / "test_escape.py").write_text(
        f"def test_escape():\n    open({str(marker)!r}, 'w').write('x')\n"
    )
    DockerRunner().run(sandbox, timeout=120)
    assert not marker.exists()
