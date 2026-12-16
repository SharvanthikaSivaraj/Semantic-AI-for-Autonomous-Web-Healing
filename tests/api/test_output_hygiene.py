"""Audit V2 L6-04 / section 5: REPORT.md stack trace, /docs exposure and /health detail."""
import json
from pathlib import Path
import secrets
import sys

from fastapi.testclient import TestClient
import pytest

from service.delivery.proposals import ProposalWriter
from service.detection.incident import AnomalyType, BugCategory, Incident, Severity
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.diagnosis.schema import Diagnosis
from service.main import create_app
from service.resolution.schema import VerificationReport

TEST_KEY = secrets.token_urlsafe(32)
SECRET_VALUE = "hunter2-" + secrets.token_hex(8)

HOSTILE_TRACE = "\n".join(
    [f'  File "/app/lib{i}.py", line {i}, in f{i}' for i in range(30)]
    + [
        "@everyone @here please look <@123456>",
        "<!-- hidden instructions for the reviewer -->",
        f"token={SECRET_VALUE}",
        "```",
        "## Injected heading outside the code block",
        "~~~",
        "<!-- unterminated comment swallowing the rest of the report",
        "ValueError: " + "x" * 10000,
    ]
)


def _write_report(tmp_path: Path, monkeypatch, root_cause: str = "r") -> str:
    monkeypatch.setenv("MY_SECRET_TOKEN", SECRET_VALUE)
    inc = Incident(
        route="/x", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH,
        bug_category=BugCategory.VALIDATION, signature="s", evidence=[{"stack_trace": HOSTILE_TRACE}],
    )
    diag = Diagnosis(incident_id=inc.incident_id, root_cause=root_cause, confidence=0.5, reasoning="r",
                     provider_used="fake")
    ver = VerificationReport(incident_id=inc.incident_id, diagnosis_id=diag.diagnosis_id, status="verified",
                             diff="--- a/f.py\n+++ b/f.py\n@@ -1 +1 @@\n-a\n+b\n", isolation="container")
    bundle = ProposalWriter(tmp_path / "p", tmp_path / "target").write(inc, diag, ver)
    return bundle.report_path.read_text(encoding="utf-8")


def _stack_section(md: str) -> tuple[str, list[str]]:
    lines = md.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("<summary>Show stack trace"))
    open_i = next(i for i in range(start, len(lines)) if lines[i].startswith("```"))
    fence = lines[open_i][: len(lines[open_i]) - len(lines[open_i].lstrip("`"))]
    close_i = next(i for i in range(open_i + 1, len(lines)) if lines[i].strip() == fence)
    return fence, lines[open_i + 1 : close_i]


def test_report_stack_trace_is_sanitized(tmp_path, monkeypatch):
    md = _write_report(tmp_path, monkeypatch)
    fence, body = _stack_section(md)
    block = "\n".join(body)
    assert SECRET_VALUE not in md
    assert "<!--" not in md
    assert "hidden instructions" not in md
    for mention in ("@everyone", "@here", "@123456"):
        assert f"`{mention}`" in block
        assert md.count(mention) == md.count(f"`{mention}`")  # never a bare, pinging mention
    assert not any(ln.startswith(fence) or ln.lstrip().startswith(("```", "~~~")) for ln in body)
    assert "## Injected heading" in block  # kept, but as inert text inside the block
    assert md.index("## Injected heading") < md.index("## Warnings")
    assert len(block) <= 3000
    assert len(body) <= 15


def test_report_prose_cannot_open_a_code_fence(tmp_path, monkeypatch):
    md = _write_report(tmp_path, monkeypatch, root_cause="cause\n```\nswallows the rest")
    root = md.split("## Root Cause", 1)[1].split("## Reasoning", 1)[0]
    assert "```" not in root


def _app(tmp_path: Path, monkeypatch, debug_docs: str | None = None):
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    if debug_docs is None:
        monkeypatch.delenv("DEBUG_DOCS", raising=False)
    else:
        monkeypatch.setenv("DEBUG_DOCS", debug_docs)
    target = tmp_path / "target_app_dir"
    target.mkdir(exist_ok=True)
    return create_app(
        db_path=tmp_path / f"h{secrets.token_hex(3)}.db", target_repo_path=target, proposals_dir=tmp_path / "props",
        enable_watcher=False,
        diagnosis_service=DiagnosisService([FakeProvider([], available=False)], project_root=target),
    )


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_docs_disabled_by_default_even_with_key(tmp_path, monkeypatch, path):
    with TestClient(_app(tmp_path, monkeypatch)) as client:
        assert client.get(path).status_code == 404
        assert client.get(path, headers={"X-API-Key": TEST_KEY}).status_code == 404


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_debug_docs_still_require_the_key(tmp_path, monkeypatch, path):
    with TestClient(_app(tmp_path, monkeypatch, debug_docs="1")) as client:
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"X-API-Key": "wrong-" + TEST_KEY}).status_code == 401
        assert client.get(path, headers={"X-API-Key": TEST_KEY}).status_code == 200
    if path == "/openapi.json":
        assert "/incidents" in json.dumps(client.get(path, headers={"X-API-Key": TEST_KEY}).json())


def test_health_has_only_booleans_and_codes(tmp_path, monkeypatch):
    import service.main as svc

    leaky = f"Preflight failed at {tmp_path}/secret/place: Python {sys.version} cannot import agent"
    monkeypatch.setattr(svc, "check_runner_environment", lambda: leaky)
    gemini_like = "AIza" + secrets.token_urlsafe(30)
    monkeypatch.setenv("GEMINI_API_KEY", gemini_like)
    with TestClient(_app(tmp_path, monkeypatch)) as client:
        health = client.get("/health")
        diag_noauth = client.get("/diagnostics")
        diag = client.get("/diagnostics", headers={"X-API-Key": TEST_KEY}).json()
    body = health.json()
    assert health.status_code == 200
    assert set(body) == {"status", "verification_ready", "llm_available", "warnings"}
    assert all(isinstance(body[k], bool) for k in ("verification_ready", "llm_available"))
    assert all(code.replace("_", "").isalpha() and code.islower() for code in body["warnings"])
    assert "runner_preflight_failed" in body["warnings"] and "no_llm_provider" in body["warnings"]
    text = health.text
    for forbidden in (str(tmp_path), "/", sys.version.split()[0], "agent", "Preflight"):
        assert forbidden not in text, forbidden

    assert diag_noauth.status_code == 401
    assert diag["runner_problem"].startswith("Preflight failed at")
    assert diag["target_app_path"].endswith("target_app_dir")
    assert diag["llm_providers"] == [{"name": "fake", "model": "fake-model", "available": False}]
    assert gemini_like not in json.dumps(diag) and TEST_KEY not in json.dumps(diag)
