import hashlib
import json
import logging
from pathlib import Path
import secrets
import shutil
import subprocess

from fastapi.testclient import TestClient
from git import Repo
import httpx
import pytest

from service.delivery.discord_notifier import DiscordNotifier
from service.delivery.hooks import DeliveryHooks
from service.delivery.proposals import ProposalWriter, check_applicable
from service.detection.incident import AnomalyType, BugCategory, Incident, Severity
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.repository import KnowledgeRepository
from service.main import create_app
from service.pipeline import Pipeline, PipelineConfig
from service.resolution.patch_applier import apply_function_patch_text
from service.resolution.schema import TestSummary, VerificationReport
from service.resolution.verifier import VerifierConfig, verify

TEST_KEY = secrets.token_urlsafe(32)  # random per run: fixed keys are rejected as placeholders

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _copy_demo_git_repo(tmp_path: Path) -> Path:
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


def _hash_all_files_including_git(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts
    }


def _make_sample_bundle_inputs():
    inc = Incident(
        incident_id="12345678-aaaa-bbbb-cccc-1234567890ab",
        route="/orders/{order_id}",
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=BugCategory.NULL_HANDLING,
        signature="/orders/{order_id}|AttributeError|main.py:get_order:56",
        evidence=[
            {
                "stack_trace": "\n".join(f"line {i}" for i in range(30)),
            }
        ],
    )
    diag = Diagnosis(
        incident_id=inc.incident_id,
        root_cause="Missing null check <!-- secret --> @everyone",
        confidence=0.92,
        proposed_patch=ProposedPatch(function_name="get_order", corrected_function="def get_order(): pass"),
        reasoning="Order lookup returned None.",
        provider_used="fake",
        regression_test="def test_reg():\n    assert True\n",
    )
    main_text = (REPO_ROOT / "demo_app" / "main.py").read_text(encoding="utf-8")
    expected_orig = (
        '@app.get("/orders/{order_id}")\n'
        "def get_order(order_id: int, db: Session = Depends(get_db)):\n"
        "    order = db.query(Order).filter(Order.id == order_id).first()\n"
        "    # BUG: no check if order is None -> AttributeError\n"
        '    return {"id": order.id, "total": order.total_price}'
    )
    corrected = (
        '@app.get("/orders/{order_id}")\n'
        "def get_order(order_id: int, db: Session = Depends(get_db)):\n"
        "    from fastapi import HTTPException\n"
        "    order = db.query(Order).filter(Order.id == order_id).first()\n"
        "    if order is None:\n"
        '        raise HTTPException(status_code=404, detail="Order not found")\n'
        '    return {"id": order.id, "total": order.total_price}'
    )
    _, real_diff = apply_function_patch_text(
        main_text,
        "get_order",
        expected_orig,
        corrected,
        relative_file="demo_app/main.py",
    )
    ver = VerificationReport(
        incident_id=inc.incident_id,
        diagnosis_id=diag.diagnosis_id,
        status="verified",
        diff=real_diff,
        pre_tests=TestSummary(passed=2, failed=3),
        post_tests=TestSummary(passed=3, failed=2),
        regression_test_valid=True,
        regression_red_to_green=True,
        regression_test_source="def test_reg():\n    assert True\n",
        fixed_existing_tests=["demo_app.tests.test_routes::test_missing_order_should_return_404"],
    )
    return inc, diag, ver


def test_proposal_writer_creates_4_files_and_git_apply_check_passes(tmp_path: Path):
    repo_dir = _copy_demo_git_repo(tmp_path)
    proposals_dir = tmp_path / "proposals"
    writer = ProposalWriter(proposals_dir=proposals_dir, target_repo_path=repo_dir)
    inc, diag, ver = _make_sample_bundle_inputs()

    bundle = writer.write(inc, diag, ver)
    assert bundle.patch_path.is_file()
    assert bundle.report_path.is_file()
    assert bundle.meta_path.is_file()
    assert bundle.regression_test_path is not None and bundle.regression_test_path.is_file()

    patch_text = bundle.patch_path.read_text(encoding="utf-8")
    assert "--- a/demo_app/main.py" in patch_text
    assert "+++ b/demo_app/main.py" in patch_text

    proc = subprocess.run(
        ["git", "apply", "--check", str(bundle.patch_path)],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


@pytest.mark.slow
def test_golden_patches_apply_with_git_apply_and_pass_demo_tests(tmp_path: Path):
    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text(encoding="utf-8")
    )
    for bug_id, spec in fixtures["golden"].items():
        bug_tmp = tmp_path / bug_id
        bug_tmp.mkdir()
        repo_dir = _copy_demo_git_repo(bug_tmp)
        inc = Incident(
            route=spec["route"],
            anomaly_type=AnomalyType(spec["anomaly_type"]),
            severity=Severity.HIGH,
            bug_category=BugCategory(spec["bug_category"]),
            signature=f"golden|{bug_id}",
            evidence=[{"file": spec["file"], "line": spec["line"], "function": spec["function_name"]}],
        )
        diag = Diagnosis(
            incident_id=inc.incident_id,
            root_cause=f"Fix {bug_id}",
            confidence=0.95,
            proposed_patch=ProposedPatch(
                function_name=spec["function_name"],
                corrected_function=spec["corrected_function"],
            ),
            reasoning="Golden patch",
            provider_used="fake",
            regression_test=spec["regression_test"],
        )
        report = verify(
            repo_dir,
            inc,
            diag,
            config=VerifierConfig(test_targets=["demo_app/tests/test_routes.py"]),
        )
        assert report.status == "verified"

        writer = ProposalWriter(proposals_dir=bug_tmp / "proposals", target_repo_path=repo_dir)
        bundle = writer.write(inc, diag, report)

        apply_proc = subprocess.run(
            ["git", "apply", str(bundle.patch_path)],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
        )
        assert apply_proc.returncode == 0, apply_proc.stderr


def test_proposal_writer_rejects_unsafe_paths_and_traversal(tmp_path: Path):
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)

    with pytest.raises(ValueError, match="Unsafe proposals_dir"):
        ProposalWriter(proposals_dir=repo_dir / "src", target_repo_path=repo_dir)

    writer = ProposalWriter(proposals_dir=tmp_path / "proposals", target_repo_path=repo_dir)
    inc, diag, ver = _make_sample_bundle_inputs()
    inc.incident_id = "../escape"
    with pytest.raises(ValueError, match="Invalid incident_id"):
        writer.write(inc, diag, ver)


def test_report_md_sanitization(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MY_SECRET_TOKEN", "topsecret_token_9999")
    repo_dir = _copy_demo_git_repo(tmp_path)
    writer = ProposalWriter(proposals_dir=tmp_path / "proposals", target_repo_path=repo_dir)
    inc, diag, ver = _make_sample_bundle_inputs()
    diag.root_cause = "Leak topsecret_token_9999 <!-- hidden --> @everyone " + ("x" * 3000)

    bundle = writer.write(inc, diag, ver)
    md = bundle.report_path.read_text(encoding="utf-8")
    assert "topsecret_token_9999" not in md
    assert "<!-- hidden -->" not in md
    assert "`@everyone`" in md
    assert "This tool never modified your repository" in md


def test_check_applicable_true_then_false_after_edit(tmp_path: Path):
    repo_dir = _copy_demo_git_repo(tmp_path)
    writer = ProposalWriter(proposals_dir=tmp_path / "proposals", target_repo_path=repo_dir)
    inc, diag, ver = _make_sample_bundle_inputs()
    bundle = writer.write(inc, diag, ver)

    before_hashes = _hash_all_files_including_git(repo_dir)
    ok, _ = check_applicable(bundle, repo_dir)
    assert ok is True
    assert _hash_all_files_including_git(repo_dir) == before_hashes

    # Modify the target file in the repo -> no longer applies cleanly.
    main_py = repo_dir / "demo_app" / "main.py"
    main_py.write_text("# completely different\n", encoding="utf-8")
    ok2, detail2 = check_applicable(bundle, repo_dir)
    assert ok2 is False
    assert "changed" in detail2.lower()


def test_no_write_guarantee_full_pipeline_with_delivery_hooks(tmp_path: Path):
    repo_dir = _copy_demo_git_repo(tmp_path)
    before_hashes = _hash_all_files_including_git(repo_dir)

    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text(encoding="utf-8")
    )
    bug03 = fixtures["golden"]["BUG-03"]
    llm_json = json.dumps(
        {
            "root_cause": "Null order",
            "reasoning": "Missing check",
            "confidence": 0.95,
            "proposed_patch": {
                "function_name": bug03["function_name"],
                "corrected_function": bug03["corrected_function"],
            },
            "regression_test": None,
        }
    )

    engine = create_db_engine(tmp_path / "k.db")
    init_db(engine)
    repo = KnowledgeRepository(create_session_factory(engine))
    hooks = DeliveryHooks(
        proposal_writer=ProposalWriter(proposals_dir=tmp_path / "proposals", target_repo_path=repo_dir),
        discord=DiscordNotifier(dry_run=True, dry_run_dir=tmp_path / "preview"),
    )
    pipeline = Pipeline(
        repo=repo,
        diagnosis_service=DiagnosisService([FakeProvider([llm_json])], project_root=repo_dir),
        target_repo_path=repo_dir,
        config=PipelineConfig(verifier_config=VerifierConfig(test_targets=["demo_app/tests/test_routes.py"])),
        hooks=hooks,
    )
    inc = Incident(
        route=bug03["route"],
        anomaly_type=AnomalyType(bug03["anomaly_type"]),
        severity=Severity.HIGH,
        bug_category=BugCategory(bug03["bug_category"]),
        signature="golden|BUG-03",
        evidence=[{"file": bug03["file"], "line": bug03["line"], "function": bug03["function_name"]}],
    )
    assert pipeline.handle_incident(inc) == "ready_for_review"

    assert _hash_all_files_including_git(repo_dir) == before_hashes
    assert subprocess.run(["git", "status", "--porcelain"], cwd=repo_dir, capture_output=True, text=True).stdout == ""
    wt = subprocess.run(["git", "worktree", "list"], cwd=repo_dir, capture_output=True, text=True).stdout.strip().splitlines()
    assert len(wt) == 1
    branches = subprocess.run(["git", "branch"], cwd=repo_dir, capture_output=True, text=True).stdout.strip().splitlines()
    assert len(branches) == 1


def test_static_guard_no_git_writes_or_github_api_in_service():
    service_dir = REPO_ROOT / "service"
    forbidden_patterns = [
        "api.github.com",
        "GITHUB_TOKEN",
        "from git import",
        "worktree(",
        "repo.git.",
    ]
    for py_file in service_dir.rglob("*.py"):
        if "__pycache__" in py_file.parts:
            continue
        text = py_file.read_text(encoding="utf-8")
        for pat in forbidden_patterns:
            assert pat not in text, f"Forbidden pattern {pat!r} found in {py_file}"

        # Allow `git apply --check` ONLY in proposals.py (inside temp dir).
        if "subprocess" in text and "git" in text:
            assert py_file.name == "proposals.py"
            assert "--check" in text


def test_discord_notifier_mentions_truncation_429_privacy_and_dry_run(tmp_path: Path, caplog, monkeypatch):
    # Disabled when unset
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    disabled = DiscordNotifier(dry_run=False)
    assert disabled.enabled is False

    # Dry run writes preview and sends nothing
    inc, diag, ver = _make_sample_bundle_inputs()
    dry = DiscordNotifier(dry_run=True, dry_run_dir=tmp_path / "preview")
    assert dry.notify_ready_for_review(inc, diag, ver, tmp_path / "proposals") is True
    preview = json.loads((tmp_path / "preview" / f"{inc.incident_id[:8]}-discord.json").read_text())
    assert preview["allowed_mentions"] == {"parse": []}

    # 429 retry_after + truncation + secret URL never logged
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content.decode("utf-8")))
        if len(calls) == 1:
            return httpx.Response(429, json={"retry_after": 0.01})
        return httpx.Response(204)

    monkeypatch.setattr("service.delivery.discord_notifier.time.sleep", lambda _s: None)
    secret_url = "https://discord.com/api/webhooks/999999/SUPER_SECRET_TOKEN"
    notifier = DiscordNotifier(
        webhook_url=secret_url,
        dry_run=False,
        transport=httpx.MockTransport(handler),
    )
    diag.root_cause = "A" * 5000
    assert notifier.notify_ready_for_review(inc, diag, ver, tmp_path / "proposals") is True
    assert len(calls) == 2
    assert calls[0]["allowed_mentions"] == {"parse": []}
    assert len(calls[0]["embeds"][0]["description"]) <= 4096

    # Failure logs without leaking webhook URL
    def fail_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"failed connecting to {secret_url}")

    with caplog.at_level(logging.WARNING):
        failing = DiscordNotifier(webhook_url=secret_url, dry_run=False, transport=httpx.MockTransport(fail_handler))
        assert failing.notify_needs_attention(inc, diag, ver) is False
    assert secret_url not in caplog.text


def test_delivery_hooks_swallow_failures_and_write_bundle_even_if_discord_fails(tmp_path: Path):
    class _BrokenDiscord(DiscordNotifier):
        def notify_ready_for_review(self, *args, **kwargs):
            raise RuntimeError("discord down")

        def notify_needs_attention(self, *args, **kwargs):
            raise RuntimeError("discord down")

    repo_dir = _copy_demo_git_repo(tmp_path)
    writer = ProposalWriter(proposals_dir=tmp_path / "proposals", target_repo_path=repo_dir)
    hooks = DeliveryHooks(proposal_writer=writer, discord=_BrokenDiscord(dry_run=False))
    inc, diag, ver = _make_sample_bundle_inputs()

    hooks.on_ready_for_review(inc, diag, ver)
    assert (tmp_path / "proposals" / inc.incident_id[:8] / "fix.patch").is_file()
    hooks.on_needs_attention(inc, diag, ver)


def test_api_proposal_endpoint_and_approve_never_modifies_repo(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SERVICE_API_KEY", TEST_KEY)
    repo_dir = _copy_demo_git_repo(tmp_path)
    before_hashes = _hash_all_files_including_git(repo_dir)

    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text(encoding="utf-8")
    )
    bug03 = fixtures["golden"]["BUG-03"]
    llm_json = json.dumps(
        {
            "root_cause": "Null order",
            "reasoning": "Missing check",
            "confidence": 0.95,
            "proposed_patch": {
                "function_name": bug03["function_name"],
                "corrected_function": bug03["corrected_function"],
            },
            "regression_test": None,
        }
    )

    app = create_app(
        db_path=tmp_path / "api.db",
        target_repo_path=repo_dir,
        proposals_dir=tmp_path / "proposals",
        diagnosis_service=DiagnosisService([FakeProvider([llm_json])], project_root=repo_dir),
        pipeline_config=PipelineConfig(verifier_config=VerifierConfig(test_targets=["demo_app/tests/test_routes.py"])),
        enable_watcher=False,
    )

    with TestClient(app) as client:
        headers = {"X-API-Key": TEST_KEY}
        assert client.get("/incidents/nonexistent/proposal").status_code == 401
        assert client.get("/incidents/nonexistent/proposal", headers=headers).status_code == 404

        inc = Incident(
            route=bug03["route"],
            anomaly_type=AnomalyType(bug03["anomaly_type"]),
            severity=Severity.HIGH,
            bug_category=BugCategory(bug03["bug_category"]),
            signature="golden|BUG-03",
            evidence=[{"file": bug03["file"], "line": bug03["line"], "function": bug03["function_name"]}],
        )
        assert app.state.pipeline.handle_incident(inc) == "ready_for_review"

        r_prop = client.get(f"/incidents/{inc.incident_id}/proposal", headers=headers)
        assert r_prop.status_code == 200
        data = r_prop.json()
        assert data["applicable"] is True
        assert "--- a/demo_app/main.py" in data["fix_patch"]

        r_app = client.post(f"/incidents/{inc.incident_id}/approve", json={"reviewer": "alice"}, headers=headers)
        assert r_app.status_code == 200
        assert r_app.json()["incident"]["status"] == "APPROVED"

    assert _hash_all_files_including_git(repo_dir) == before_hashes
