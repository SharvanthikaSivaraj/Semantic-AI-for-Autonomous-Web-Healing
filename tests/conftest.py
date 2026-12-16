import pytest


@pytest.fixture(autouse=True)
def _allow_process_runner_for_unit_tests(monkeypatch):
    """Unit tests run patched fixture code locally; production default requires Docker.

    Tests that exercise the refusal path delete this variable explicitly.
    """
    monkeypatch.setenv("ALLOW_UNSAFE_SUBPROCESS_RUNNER", "1")
    monkeypatch.delenv("RUNNER", raising=False)
