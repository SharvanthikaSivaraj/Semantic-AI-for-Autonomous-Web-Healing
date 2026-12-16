"""Real-container checks for DockerRunner (marker `docker`: needs Docker AND the runner image).

Run in CI by the `docker-runner` job (REQUIRE_DOCKER_TESTS=1 turns a skip into a failure there).
"""
import json
from pathlib import Path
import secrets
import shutil
import subprocess

import pytest

from service.detection.incident import AnomalyType, BugCategory, Incident, Severity
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.resolution.test_runner import DockerRunner
from service.resolution.verifier import VerifierConfig, verify

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

INSIDE = '''
import os, pathlib, socket
import pytest

def test_runs_as_non_root():
    assert os.getuid() != 0 and os.getgid() != 0

def test_sandbox_copy_is_writable():
    pathlib.Path("created_in_container.db").write_text("ok")

def test_tmp_is_writable():
    pathlib.Path("/tmp/probe").write_text("ok")

@pytest.mark.parametrize("path", ["/heal_probe", "/etc/heal_probe", "/usr/heal_probe", "/opt/heal_probe",
                                  "/var/heal_probe", "/home/heal_probe", "/usr/local/lib/heal_probe"])
def test_cannot_write_outside_work_and_tmp(path):
    with pytest.raises(OSError):
        pathlib.Path(path).write_text("x")

def test_no_network():
    with pytest.raises(OSError):
        socket.create_connection(("1.1.1.1", 53), timeout=3)
    with pytest.raises(OSError):
        socket.getaddrinfo("example.com", 443)

def test_no_capabilities():
    cap_eff = next(l for l in open("/proc/self/status") if l.startswith("CapEff:")).split()[1]
    assert int(cap_eff, 16) == 0

def test_no_privilege_escalation():
    flag = next(l for l in open("/proc/self/status") if l.startswith("NoNewPrivs:")).split()[1]
    assert flag == "1"

def test_no_docker_socket_and_no_host_secrets():
    assert not os.path.exists("/var/run/docker.sock")
    leaked = [k for k in os.environ if k.endswith(("_API_KEY", "_TOKEN")) or k == "HOST_ONLY_MARKER"]
    assert leaked == []
'''
INSIDE_TESTS = 14


def _sandbox(tmp_path: Path, source: str) -> Path:
    sbx = tmp_path / "sbx"
    sbx.mkdir()
    (sbx / "test_inside.py").write_text(source)
    return sbx


def test_container_confinement(tmp_path, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", secrets.token_urlsafe(24))
    monkeypatch.setenv("HOST_ONLY_MARKER", "1")
    sbx = _sandbox(tmp_path, INSIDE)
    summary = DockerRunner().run(sbx, timeout=180)
    assert not summary.crashed, summary.output_tail
    assert summary.failed == 0 and summary.errors == 0, summary.failed_ids
    assert summary.passed == INSIDE_TESTS
    assert (sbx / "created_in_container.db").read_text() == "ok"  # the copy (and only it) was writable


def test_host_paths_are_not_reachable(tmp_path):
    marker = tmp_path / "host_marker.txt"
    sbx = _sandbox(tmp_path, f"def test_escape():\n    open({str(marker)!r}, 'w').write('x')\n")
    DockerRunner().run(sbx, timeout=120)
    assert not marker.exists()


def test_timeout_kills_and_removes_the_container(tmp_path):
    sbx = _sandbox(tmp_path, "import time\n\ndef test_hang():\n    time.sleep(600)\n")
    runner = DockerRunner()
    summary = runner.run(sbx, timeout=8)
    assert summary.timed_out
    left = subprocess.run(["docker", "ps", "-aq", "--filter", "name=heal-runner-"], capture_output=True, text=True)
    assert left.stdout.strip() == ""


def test_demo_golden_fix_verifies_in_a_container(tmp_path):
    """The demo app's tests create a SQLite file next to the code: needs the read-write sandbox copy."""
    repo = tmp_path / "demo_repo"
    shutil.copytree(REPO_ROOT / "demo_app", repo / "demo_app", ignore=shutil.ignore_patterns("__pycache__", "*.db"))
    spec = json.loads((REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text())["golden"]["BUG-03"]
    inc = Incident(route=spec["route"], anomaly_type=AnomalyType(spec["anomaly_type"]), severity=Severity.HIGH,
                   bug_category=BugCategory(spec["bug_category"]), signature="golden|BUG-03",
                   evidence=[{"file": spec["file"], "line": spec["line"], "function": spec["function_name"]}])
    diag = Diagnosis(incident_id=inc.incident_id, root_cause="r", confidence=0.9, reasoning="r",
                     provider_used="golden", regression_test=spec["regression_test"],
                     proposed_patch=ProposedPatch(function_name=spec["function_name"],
                                                  corrected_function=spec["corrected_function"]))
    report = verify(repo, inc, diag, config=VerifierConfig(test_targets=["demo_app/tests/test_routes.py"]),
                    runner=DockerRunner())
    assert report.isolation == "container"
    assert report.status == "verified", report.warnings
