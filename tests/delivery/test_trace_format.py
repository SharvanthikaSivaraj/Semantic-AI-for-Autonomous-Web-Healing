"""Human-readable traces and display paths everywhere a person reads them (REPORT.md, Discord, API)."""
import json
import os
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import httpx
import pytest

from service.delivery.discord_notifier import DiscordNotifier
from service.delivery.proposals import ProposalWriter
from service.delivery.trace_format import display_path, format_trace_for_humans, scrub_paths
from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.diagnosis.schema import Diagnosis
from service.main import create_app
from service.resolution.schema import VerificationReport

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
# Captured from the demo app during the audit (user's home anonymized to /Users/dev): 20 frames,
# 18 of them starlette/fastapi/anyio inside a project-local virtualenv (seman313/lib/python3.13/...).
AUDIT_TRACE = (REPO_ROOT / "tests" / "fixtures" / "audit_trace_get_order.txt").read_text(encoding="utf-8")
AUDIT_ROOT = "/Users/dev/Desktop/MyProjects/Semantic-AI-for-Autonomous-Web-Healing"
ABSOLUTE_MARKERS = ("/Users/", "/home/", "C:\\", "/var/folders", "/private/var")
TEST_KEY = secrets.token_urlsafe(32)


def _frames(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip().startswith("File ")]


def test_audit_trace_keeps_only_project_frames_and_the_exception():
    out = format_trace_for_humans(AUDIT_TRACE, AUDIT_ROOT)
    assert _frames(out) == [
        'File "agent/middleware.py", line 84, in __call__',
        'File "demo_app/main.py", line 57, in get_order',
    ]
    assert 'return {"id": order.id, "total": order.total_price}' in out  # last project frame's source
    assert out.rstrip().endswith("AttributeError: 'NoneType' object has no attribute 'id'")
    assert "framework frames hidden" in out
    for gone in ("/Users/", "site-packages", "anyio", "starlette", "seman313"):
        assert gone not in out, gone


def test_framework_runs_collapse_to_one_line_each():
    out = format_trace_for_humans(AUDIT_TRACE, AUDIT_ROOT)
    hidden = [ln for ln in out.splitlines() if "framework frame" in ln]
    assert hidden == ["  ... 18 framework frames hidden ..."]


def test_last_project_frame_survives_when_the_error_is_raised_inside_a_library():
    root = "/srv/app"
    frames = [f'  File "{root}/svc/m{i}.py", line {i}, in f{i}\n    call_{i}()\n' for i in range(10)]
    trace = (
        "Traceback (most recent call last):\n" + "".join(frames)
        + '  File "/usr/lib/python3.12/json/decoder.py", line 337, in decode\n    obj, end = self.raw_decode(s)\n'
        + "json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n"
    )
    out = format_trace_for_humans(trace, root, max_project_frames=6)
    assert [f.split('"')[1] for f in _frames(out)] == [f"svc/m{i}.py" for i in range(4, 10)]
    assert "... 4 earlier frames hidden ..." in out and "... 1 framework frame hidden ..." in out
    assert "call_9()" in out and out.rstrip().endswith("(char 0)")


def test_home_directory_becomes_tilde_outside_the_project(monkeypatch):
    monkeypatch.setenv("HOME", "/Users/dev")
    trace = (
        "Traceback (most recent call last):\n"
        '  File "/Users/dev/other-checkout/tool.py", line 3, in run\n    load()\n'
        "FileNotFoundError: [Errno 2] No such file: '/Users/dev/secrets/config.yaml' (also /etc/hosts)\n"
    )
    out = format_trace_for_humans(trace, "/srv/unrelated")
    assert 'File "~/other-checkout/tool.py", line 3, in run' in out
    assert "'~/secrets/config.yaml'" in out and "/etc/hosts" in out
    assert "/Users/" not in out
    assert scrub_paths("/Users/dev", None) == "~" and scrub_paths("/Users/devops/x", None) == "/Users/devops/x"


def test_chained_exceptions_keep_their_separator_lines():
    trace = (
        "Traceback (most recent call last):\n"
        '  File "/srv/app/a.py", line 1, in f\n    g()\n'
        "KeyError: 'k'\n\nDuring handling of the above exception, another exception occurred:\n\n"
        "Traceback (most recent call last):\n"
        '  File "/srv/app/a.py", line 3, in f\n    raise ValueError("bad")\n'
        "ValueError: bad\n"
    )
    out = format_trace_for_humans(trace, "/srv/app")
    assert "KeyError: 'k'" in out and "During handling of the above exception" in out
    assert out.rstrip().endswith("ValueError: bad")


@pytest.mark.parametrize(
    "bad",
    [None, "", "   ", b"\x00\xff\xfe", {"not": "a trace"}, 12345, "File \"x\", line notanumber",
     "Traceback (most recent call last):\n", "random text\x00 with nul\n" * 5,
     "  File \"/a.py\", line 1, in f\n" * 20000, "Error: " + "é" * 50000, "\ud800 lone surrogate"],
)
def test_malformed_input_never_raises_and_is_bounded(bad):
    out = format_trace_for_humans(bad, "/srv/app")
    assert isinstance(out, str) and len(out) <= 3000


def test_non_python_trace_falls_back_to_a_sanitized_tail(monkeypatch):
    monkeypatch.setenv("HOME", "/Users/dev")
    js = "\n".join([f"    at fn{i} (/Users/dev/app/node_modules/x/index.js:{i}:5)" for i in range(40)])
    out = format_trace_for_humans("TypeError: boom @everyone\n" + js, "/srv/app")
    assert out.count("\n") <= 14 and "fn39" in out and "/Users/" not in out


def test_sanitization_still_applies_inside_traces(monkeypatch):
    secret = "tok_" + secrets.token_hex(12)
    monkeypatch.setenv("MY_SECRET_TOKEN", secret)
    trace = (
        "Traceback (most recent call last):\n"
        '  File "/srv/app/main.py", line 9, in h\n    notify("@everyone")\n'
        f"ValueError: @everyone @here <!-- hide me --> token={secret}\n```\n# injected heading\n~~~\n<!-- open"
    )
    out = format_trace_for_humans(trace, "/srv/app")
    assert secret not in out
    assert "<!--" not in out and "hide me" not in out
    assert out.count("@everyone") == out.count("`@everyone`") and "`@here`" in out
    assert not any(ln.lstrip().startswith(("```", "~~~")) for ln in out.splitlines())
    long = format_trace_for_humans(
        "Traceback (most recent call last):\n" + '  File "/srv/app/m.py", line 1, in f\n    x()\n'
        + "ValueError: " + "x" * 10000, "/srv/app",
    )
    assert "ValueError: xxx" in long and len(long) <= 3000


def test_display_path_is_relative_or_tilde(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "proposals" / "abcd1234").mkdir(parents=True)
    assert display_path(repo / "proposals" / "abcd1234", repo) == "proposals/abcd1234"
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert display_path(tmp_path / "home" / "p" / "x", repo) == "~/p/x"
    # Outside project, home and $TMPDIR: never the full path (it can encode the user name).
    monkeypatch.setenv("TMPDIR", str(tmp_path / "tmp"))
    monkeypatch.setenv("HOME", "/Users/dev")
    assert display_path("/opt/-Users-dev-x/proposals/abcd1234", repo) == "…/proposals/abcd1234"


def _incident(trace: str) -> Incident:
    return Incident(route="/orders/{order_id}", anomaly_type=AnomalyType.NEW_EXCEPTION, severity=Severity.HIGH,
                    bug_category=BugCategory.NULL_HANDLING, signature="sig", evidence=[{"stack_trace": trace}])


def _bundle_inputs(trace: str, root_cause: str = "order is None", root: str = AUDIT_ROOT):
    inc = _incident(trace)
    diag = Diagnosis(incident_id=inc.incident_id, root_cause=root_cause, confidence=0.9, reasoning="r",
                     provider_used="fake")
    ver = VerificationReport(incident_id=inc.incident_id, diagnosis_id=diag.diagnosis_id, status="verified",
                             diff="--- a/demo_app/main.py\n+++ b/demo_app/main.py\n@@ -1 +1 @@\n-a\n+b\n",
                             isolation="process-only",
                             warnings=[f"Process-only isolation: copy at {root}/x"])
    return inc, diag, ver


def _assert_no_absolute_paths(text: str, where: str) -> None:
    for marker in ABSOLUTE_MARKERS:
        assert marker not in text, f"{marker!r} in {where}"


def test_report_and_meta_show_project_frames_and_no_absolute_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", "/Users/dev")
    inc, diag, ver = _bundle_inputs(AUDIT_TRACE, root_cause=f"Crash in {AUDIT_ROOT}/demo_app/main.py:57")
    proposals = tmp_path / "proposals_outside_repo"
    bundle = ProposalWriter(proposals, AUDIT_ROOT).write(inc, diag, ver)
    report = bundle.report_path.read_text()
    meta = bundle.meta_path.read_text()
    section = report.split("## Stack Trace", 1)[1].split("## Warnings", 1)[0]
    assert 'File "demo_app/main.py", line 57, in get_order' in section
    assert "anyio" not in section and "framework frames hidden" in section
    assert "Crash in demo_app/main.py:57" in report
    _assert_no_absolute_paths(report, "REPORT.md")
    _assert_no_absolute_paths(meta, "meta.json")
    if os.environ.get("TMPDIR"):
        assert "git apply --check $TMPDIR/" in report


def test_discord_payloads_show_project_frames_and_no_absolute_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", "/Users/dev")
    sent = []
    transport = httpx.MockTransport(lambda req: sent.append(json.loads(req.content)) or httpx.Response(204))
    notifier = DiscordNotifier(webhook_url="https://discord.example/webhook", dry_run=False,
                               transport=transport, project_root=AUDIT_ROOT)
    inc, diag, ver = _bundle_inputs(AUDIT_TRACE, root_cause=f"see {AUDIT_ROOT}/demo_app/main.py")
    assert notifier.notify_ready_for_review(inc, diag, ver, f"{AUDIT_ROOT}/proposals/{inc.incident_id[:8]}")
    assert notifier.notify_needs_attention(inc, diag, None)
    assert len(sent) == 2
    for payload in sent:
        text = json.dumps(payload)
        _assert_no_absolute_paths(text, "Discord payload")
        fields = {f["name"]: f["value"] for f in payload["embeds"][0]["fields"]}
        assert 'demo_app/main.py", line 57' in fields["Stack trace (project frames)"]
        assert payload["allowed_mentions"] == {"parse": []}
    assert {f["name"]: f["value"] for f in sent[0]["embeds"][0]["fields"]}["Proposal Folder"].startswith("proposals/")


def _trace_under(root: Path) -> str:
    return (
        "Traceback (most recent call last):\n"
        f'  File "{root}/.venv/lib/python3.12/site-packages/starlette/routing.py", line 1, in app\n    await x()\n'
        f'  File "{Path.home()}/elsewhere/helper.py", line 2, in h\n    run()\n'
        f'  File "{root}/demo_app/main.py", line 57, in get_order\n    return order.id\n'
        f"AttributeError: 'NoneType' object has no attribute 'id' (cwd={root} @everyone)\n"
    )


def test_api_public_and_authenticated_views(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    secret = "tok_" + secrets.token_hex(12)
    monkeypatch.setenv("MY_SECRET_TOKEN", secret)
    target = tmp_path / "target"
    target.mkdir()
    app = create_app(
        db_path=tmp_path / "k.db", target_repo_path=target, proposals_dir=tmp_path / "proposals",
        enable_watcher=False, demo_mode=True,
        diagnosis_service=DiagnosisService([FakeProvider([], available=False)], project_root=target),
    )
    trace = _trace_under(target) + f"token={secret}\n"
    with TestClient(app) as client:
        repo = app.state.repo
        inc, diag, ver = _bundle_inputs(
            trace, root_cause=f"Crash at {target}/demo_app/main.py and {Path.home()}/x", root=str(target)
        )
        repo.upsert_incident(inc)
        repo.save_diagnosis(diag)
        repo.save_verification(ver.model_copy(update={"diff": f"--- a/demo_app/main.py\n+++ b/demo_app/main.py\n# {target}\n"}))
        repo.set_status(inc.incident_id, IncidentStatus.PENDING_APPROVAL)
        app.state.proposal_writer.write(inc, diag, ver)
        headers = {"X-API-Key": TEST_KEY}

        public = [client.get(p) for p in ("/public/incidents", "/public/stats", "/public/incidents?raw=1", "/health")]
        for r in public:
            assert r.status_code == 200
            _assert_no_absolute_paths(r.text, r.url.path)
            assert secret not in r.text
        assert "demo_app/main.py" in public[0].text

        human = client.get(f"/incidents/{inc.incident_id}", headers=headers).json()
        st = human["incident"]["evidence"][0]["stack_trace"]
        assert _frames(st) == ['File "~/elsewhere/helper.py", line 2, in h', 'File "demo_app/main.py", line 57, in get_order']
        assert "site-packages" not in st and "`@everyone`" in st
        _assert_no_absolute_paths(json.dumps(human["incident"]["evidence"]), "/incidents/{id} evidence")
        listed = client.get("/incidents", headers=headers).json()
        _assert_no_absolute_paths(json.dumps([r["evidence"] for r in listed]), "/incidents evidence")

        raw = client.get(f"/incidents/{inc.incident_id}?raw=1", headers=headers).json()
        raw_st = raw["incident"]["evidence"][0]["stack_trace"]
        assert f"{target}/.venv/lib/python3.12/site-packages" in raw_st  # original frames and paths
        assert secret not in raw_st  # but still redacted
        assert client.get(f"/incidents/{inc.incident_id}?raw=1").status_code == 401

        proposal = client.get(f"/incidents/{inc.incident_id}/proposal", headers=headers).json()
        assert 'File "demo_app/main.py", line 57' in proposal["stack_trace"]
        _assert_no_absolute_paths(json.dumps({k: proposal[k] for k in ("proposal_dir", "stack_trace", "report_md", "meta")}),
                                  "proposal endpoint")


def test_every_display_site_uses_the_helper():
    """Static guard: a new display path that skips the helper should show up in review."""
    for rel in ("service/delivery/proposals.py", "service/delivery/discord_notifier.py", "service/main.py"):
        assert "format_trace_for_humans(" in (REPO_ROOT / rel).read_text(), rel
    main = (REPO_ROOT / "service" / "main.py").read_text()
    public = main.split('"/public/incidents"', 1)[1].split('"/incidents"', 1)[0]
    assert "evidence" not in public  # public views never expose evidence, formatted or raw
