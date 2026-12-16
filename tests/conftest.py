import os
import shutil
import subprocess

import pytest

DEFAULT_RUNNER_IMAGE = "web-healing-runner:latest"
_docker_state: dict[str, object] = {}


def _docker_ready() -> tuple[bool, str]:
    """Docker CLI + daemon usable AND the runner image present locally (checked once per session)."""
    if "ready" not in _docker_state:
        image = os.getenv("RUNNER_IMAGE") or DEFAULT_RUNNER_IMAGE
        reason = ""
        if shutil.which("docker") is None:
            reason = "docker CLI not available"
        else:
            try:
                if subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode != 0:
                    reason = "docker daemon not reachable"
                elif subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=20).returncode != 0:
                    reason = f"runner image {image} not built (docker build -f infra/Dockerfile.runner -t {image} .)"
            except (OSError, subprocess.SubprocessError) as exc:
                reason = f"docker check failed: {type(exc).__name__}"
        _docker_state["ready"], _docker_state["reason"] = (reason == ""), reason
    return bool(_docker_state["ready"]), str(_docker_state["reason"])


def pytest_collection_modifyitems(config, items):
    docker_items = [i for i in items if i.get_closest_marker("docker")]
    if not docker_items:
        return
    ready, reason = _docker_ready()
    if ready:
        return
    if os.getenv("REQUIRE_DOCKER_TESTS") == "1":  # the CI docker-runner job: never pass by skipping
        raise pytest.UsageError(f"REQUIRE_DOCKER_TESTS=1 but Docker tests cannot run: {reason}")
    for item in docker_items:
        item.add_marker(pytest.mark.skip(reason=reason))


@pytest.fixture(autouse=True)
def _deterministic_runner(request, monkeypatch):
    """Runner selection must never depend on whether Docker happens to be installed.

    Every test not marked `docker` runs patched fixture code with the process-only runner, chosen
    explicitly. (The production default is unchanged: RUNNER=auto, Docker if usable, otherwise fail
    closed.) Tests of runner selection / fail-closed behaviour set RUNNER themselves and mock
    docker_usable(). Tests marked `docker` keep the real environment.
    """
    if request.node.get_closest_marker("docker"):
        return
    monkeypatch.setenv("RUNNER", "subprocess")
    monkeypatch.setenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", "1")
    monkeypatch.delenv("RUNNER_IMAGE", raising=False)
