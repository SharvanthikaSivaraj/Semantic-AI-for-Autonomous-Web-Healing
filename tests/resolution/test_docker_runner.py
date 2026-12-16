from pathlib import Path
import shutil

import pytest

from service.resolution.test_runner import DockerRunner, get_test_runner


def test_docker_runner_command_hardening_flags(tmp_path: Path):
    runner = DockerRunner(image="web-healing-runner:test")
    cmd = runner.build_command(
        sandbox_path=tmp_path / "sbx",
        results_dir=tmp_path / "res",
        container_name="heal-test-1",
        targets=["tests/"],
    )
    assert isinstance(cmd, list)
    joined = " ".join(cmd)
    assert "--network none" in joined
    assert "--read-only" in joined
    assert "--cap-drop ALL" in joined
    assert "--security-opt no-new-privileges" in joined
    assert "--pids-limit 256" in joined
    assert "--memory 1g" in joined
    assert "--cpus 1" in joined
    assert "--user 65534:65534" in joined
    assert "docker.sock" not in joined
    assert "GEMINI_API_KEY" not in joined
    assert "SERVICE_API_KEY" not in joined


def test_docker_runner_fails_closed_when_docker_absent(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("RUNNER", "docker")
    monkeypatch.setattr("service.resolution.test_runner.shutil.which", lambda _cmd: None)
    with pytest.raises(RuntimeError, match="docker"):
        get_test_runner()
    with pytest.raises(RuntimeError, match="docker"):
        DockerRunner().run(tmp_path)


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not available")
def test_docker_runner_integration(tmp_path: Path):
    runner = DockerRunner()
    assert runner.image
