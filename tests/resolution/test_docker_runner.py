import os
from pathlib import Path
import secrets
import time

import pytest

from service.resolution.test_runner import DockerRunner, get_test_runner
from service.resolution.verifier import check_runner_environment


def _cmd(tmp_path: Path) -> list[str]:
    return DockerRunner(image="web-healing-runner:test").build_command(
        sandbox_path=tmp_path / "sbx", results_dir=tmp_path / "res", container_name="heal-test-1", targets=["tests/"],
    )


def test_docker_runner_command_hardening_flags(tmp_path: Path, monkeypatch):
    host_secret = secrets.token_urlsafe(24)
    monkeypatch.setenv("GEMINI_API_KEY", host_secret)
    cmd = _cmd(tmp_path)
    assert isinstance(cmd, list)
    joined = " ".join(cmd)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                 "--pids-limit 256", "--memory 1g", "--cpus 1", "--rm",
                 "--tmpfs /tmp:rw,noexec,nosuid,size=256m"):
        assert flag in joined, flag
    # Only the throwaway sandbox copy and the results dir are mounted (both writable), nothing else.
    mounts = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-v"]
    assert mounts == [f"{tmp_path / 'sbx'}:/work:rw", f"{tmp_path / 'res'}:/results:rw"]
    assert "docker.sock" not in joined and "--privileged" not in joined and "--network host" not in joined
    # Only these four environment values reach the container; no host variables, no secrets.
    envs = [cmd[i + 1] for i, a in enumerate(cmd) if a == "-e"]
    assert envs == ["PYTHONDONTWRITEBYTECODE=1", "HOME=/tmp", "TMPDIR=/tmp", "PYTHONPATH=/work"]
    assert "--env-file" not in cmd
    for secret in ("GEMINI_API_KEY", "SERVICE_API_KEY", host_secret):
        assert secret not in joined


def test_container_user_is_never_root(tmp_path: Path, monkeypatch):
    import service.resolution.test_runner as tr

    cmd = _cmd(tmp_path)
    user = cmd[cmd.index("--user") + 1]
    uid, gid = user.split(":")
    assert uid != "0" and gid != "0" and user == f"{os.getuid()}:{os.getgid()}"
    # A service running as root falls back to nobody and opens only the throwaway dirs for it.
    monkeypatch.setattr(tr.os, "getuid", lambda: 0)
    monkeypatch.setattr(tr.os, "getgid", lambda: 0)
    cmd = _cmd(tmp_path)
    assert cmd[cmd.index("--user") + 1] == "65534:65534"
    sbx = tmp_path / "copy"
    (sbx / "pkg").mkdir(parents=True)
    (sbx / "pkg" / "m.py").write_text("x = 1\n")
    os.chmod(sbx / "pkg", 0o700)
    tr._open_for_nobody(sbx)
    assert (sbx / "pkg").stat().st_mode & 0o777 == 0o777
    assert (sbx / "pkg" / "m.py").stat().st_mode & 0o666 == 0o666


def _fake_docker(tmp_path: Path, run_behaviour: str) -> Path:
    """A docker CLI stand-in that logs its calls; `run` behaves as requested."""
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    log = tmp_path / "docker_calls.log"
    (bin_dir / "docker").write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> "{log}"\n'
        'case "$1" in\n'
        f"  run) {run_behaviour} ;;\n"
        "  ps) exit 0 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )
    (bin_dir / "docker").chmod(0o755)
    return bin_dir


def test_timeout_force_removes_the_container_and_returns(tmp_path: Path, monkeypatch):
    bin_dir = _fake_docker(tmp_path, "trap '' TERM; sleep 300")  # a container that never finishes
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    sbx = tmp_path / "sbx"
    sbx.mkdir()
    start = time.monotonic()
    summary = DockerRunner(image="img:test").run(sbx, timeout=1.0)
    assert summary.timed_out is True
    assert time.monotonic() - start < 30
    calls = (tmp_path / "docker_calls.log").read_text().splitlines()
    name = next(c.split("--name ")[1].split()[0] for c in calls if c.startswith("run "))
    assert f"rm -f {name}" in calls  # removed even if it was still being created


def test_missing_runner_image_is_a_preflight_error_not_a_verdict(tmp_path: Path, monkeypatch):
    """CI before this fix: Docker present, image absent -> 'error' with the docker message."""
    bin_dir = _fake_docker(tmp_path, "echo \"pull access denied, repository does not exist\" >&2; exit 125")
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    problem = check_runner_environment(DockerRunner(image="web-healing-runner:missing"))
    assert problem and "repository does not exist" in problem


def test_docker_runner_fails_closed_when_docker_absent(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RUNNER", "docker")
    monkeypatch.setattr("service.resolution.test_runner.shutil.which", lambda _cmd: None)
    with pytest.raises(RuntimeError, match="docker"):
        get_test_runner()
    with pytest.raises(RuntimeError, match="docker"):
        DockerRunner().run(tmp_path)


@pytest.mark.docker
def test_runner_image_has_agent_and_passes_preflight():
    assert check_runner_environment(DockerRunner()) is None
