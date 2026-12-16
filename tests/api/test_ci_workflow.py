"""CI hygiene: pinned actions, no credentials, deterministic runners, process-only opt-in confined."""
from pathlib import Path
import re

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CI = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def _jobs() -> dict[str, str]:
    body = CI.split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([a-z][a-z0-9-]*):\n", body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def test_actions_pinned_to_full_sha_with_version_comment():
    uses = re.findall(r"uses:\s*(\S+)(.*)", CI)
    assert uses
    for ref, rest in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"#\s*v\d+", rest), f"{ref} needs a version comment"
    assert "@v4" not in CI and "@v5" not in CI  # the Node 20 majors


def test_every_checkout_drops_credentials():
    for name, job in _jobs().items():
        n_checkout = job.count("actions/checkout@")
        assert n_checkout == job.count("persist-credentials: false"), name


def test_matrix_does_not_fail_fast():
    assert "fail-fast: false" in _jobs()["test"]


def test_process_only_opt_in_only_in_the_golden_fix_benchmark_job():
    jobs = _jobs()
    with_opt_in = [n for n, j in jobs.items() if "ALLOW_UNSAFE_SUBPROCESS_RUNNER" in j]
    assert with_opt_in == ["benchmark-offline"]
    bench = jobs["benchmark-offline"]
    assert "RUNNER: subprocess" in bench and "golden" in bench.lower() and "no LLM" in bench
    header = CI.split("\njobs:\n", 1)[0]
    assert "ALLOW_UNSAFE_SUBPROCESS_RUNNER" not in header  # never workflow-wide


def test_docker_job_builds_the_expected_image_and_cannot_skip_silently(monkeypatch):
    from service.resolution.test_runner import DockerRunner

    monkeypatch.delenv("RUNNER_IMAGE", raising=False)
    default_image = DockerRunner().image  # the name the code looks for when RUNNER_IMAGE is unset
    job = _jobs()["docker-runner"]
    assert f"RUNNER_IMAGE: {default_image}" in job
    assert 'docker build -f infra/Dockerfile.runner -t "$RUNNER_IMAGE" .' in job
    assert 'REQUIRE_DOCKER_TESTS: "1"' in job and "-m docker" in job
    assert "not docker" in _jobs()["test"]
