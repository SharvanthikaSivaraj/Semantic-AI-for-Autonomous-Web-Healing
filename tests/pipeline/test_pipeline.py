import json
from pathlib import Path
import shutil

from git import Repo

from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.repository import KnowledgeRepository
from service.pipeline import Pipeline, PipelineConfig, PipelineHooks
from service.resolution.verifier import VerifierConfig

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_repo(tmp_path: Path) -> KnowledgeRepository:
    engine = create_db_engine(tmp_path / "pipeline.db")
    init_db(engine)
    return KnowledgeRepository(create_session_factory(engine))


def _copy_demo_repo(tmp_path: Path) -> Path:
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


class _RecordingHooks(PipelineHooks):
    def __init__(self, should_raise: bool = False) -> None:
        self.ready: list[str] = []
        self.attention: list[str] = []
        self.should_raise = should_raise

    def on_ready_for_review(self, incident, diagnosis, verification):
        if self.should_raise:
            raise RuntimeError("hook boom")
        self.ready.append(incident.incident_id)

    def on_needs_attention(self, incident, diagnosis, verification):
        if self.should_raise:
            raise RuntimeError("hook boom")
        self.attention.append(incident.incident_id)


def test_feedback_loop_injects_rejection_reason_into_next_prompt(tmp_path: Path):
    repo = _make_repo(tmp_path)
    target = tmp_path / "app_repo"
    target.mkdir()
    (target / "app.py").write_text("def f():\n    return None.x\n", encoding="utf-8")

    # 1. Run pipeline once with a no-patch/unverified diagnosis, then reject it with a reason.
    resp1 = json.dumps(
        {
            "root_cause": "Missing null check",
            "reasoning": "x accessed on None",
            "confidence": 0.9,
            "proposed_patch": None,
            "regression_test": None,
        }
    )
    provider = FakeProvider([resp1, resp1])
    diag_svc = DiagnosisService([provider], project_root=target)
    pipeline = Pipeline(
        repo=repo,
        diagnosis_service=diag_svc,
        target_repo_path=target,
        config=PipelineConfig(signature_cooldown_seconds=0),
    )

    inc1 = Incident(
        route="/checkout",
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=BugCategory.NULL_HANDLING,
        signature="/checkout|AttributeError|app.py:f:2",
        evidence=[{"file": "app.py", "line": 2}],
    )
    assert pipeline.handle_incident(inc1) == "needs_attention"
    repo.record_review(inc1.incident_id, "rejected", reason="breaks the checkout flow")
    repo.set_status(inc1.incident_id, IncidentStatus.REJECTED)

    # 2. Trigger a similar incident -> prompt sent to FakeProvider must contain rejection reason.
    inc2 = Incident(
        route="/checkout",
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=BugCategory.NULL_HANDLING,
        signature="/checkout|AttributeError|app.py:f:2",
        evidence=[{"file": "app.py", "line": 2}],
    )
    pipeline.handle_incident(inc2)
    assert len(provider.prompts) == 2
    assert "breaks the checkout flow" in provider.prompts[1]


def test_pipeline_golden_patch_ready_for_review_and_timings(tmp_path: Path):
    repo = _make_repo(tmp_path)
    demo_repo = _copy_demo_repo(tmp_path)
    fixtures = json.loads(
        (REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text(encoding="utf-8")
    )
    bug03 = fixtures["golden"]["BUG-03"]

    llm_json = json.dumps(
        {
            "root_cause": "Order lookup returned None without a 404 check.",
            "reasoning": "order.id raises AttributeError when order is None.",
            "confidence": 0.95,
            "proposed_patch": {
                "function_name": bug03["function_name"],
                "corrected_function": bug03["corrected_function"],
            },
            "regression_test": None,
        }
    )
    hooks = _RecordingHooks()
    diag_svc = DiagnosisService([FakeProvider([llm_json])], project_root=demo_repo)
    pipeline = Pipeline(
        repo=repo,
        diagnosis_service=diag_svc,
        target_repo_path=demo_repo,
        config=PipelineConfig(
            verifier_config=VerifierConfig(test_targets=["demo_app/tests/test_routes.py"])
        ),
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
    outcome = pipeline.handle_incident(inc)
    assert outcome == "ready_for_review"
    assert hooks.ready == [inc.incident_id]

    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle is not None
    assert bundle["incident"].status == IncidentStatus.PENDING_APPROVAL.value
    assert bundle["verification"].status == "verified"

    stats = repo.stats()
    assert stats["total_llm_diagnosed"] == 1


def test_pipeline_no_patch_unverified_and_hook_errors(tmp_path: Path):
    repo = _make_repo(tmp_path)
    target = tmp_path / "tiny"
    (target / "tests").mkdir(parents=True)
    (target / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (target / "tests" / "test_app.py").write_text("from app import f\ndef test_f():\n    assert f() == 1\n", encoding="utf-8")

    # 1. No-patch diagnosis -> NEEDS_ATTENTION
    no_patch_json = json.dumps(
        {
            "root_cause": "Cannot fix safely",
            "reasoning": "Unclear",
            "confidence": 0.2,
            "proposed_patch": None,
            "regression_test": None,
        }
    )
    hooks = _RecordingHooks(should_raise=True)  # Also verifies raising hooks do not crash pipeline.
    p1 = Pipeline(
        repo=repo,
        diagnosis_service=DiagnosisService([FakeProvider([no_patch_json])], project_root=target),
        target_repo_path=target,
        hooks=hooks,
    )
    inc1 = Incident(
        route="/f",
        anomaly_type=AnomalyType.STATIC_SCAN,
        severity=Severity.MEDIUM,
        bug_category=BugCategory.UNKNOWN,
        signature="sig-nopatch",
        evidence=[{"file": "app.py", "line": 2, "function": "f"}],
    )
    assert p1.handle_incident(inc1) == "needs_attention"
    assert repo.get_incident_bundle(inc1.incident_id)["incident"].status == IncidentStatus.NEEDS_ATTENTION.value

    # 2. Unverified patch -> NEEDS_ATTENTION (with require_verified=True)
    noop_json = json.dumps(
        {
            "root_cause": "Minor note",
            "reasoning": "No-op",
            "confidence": 0.5,
            "proposed_patch": {"function_name": "f", "corrected_function": "def f():\n    # note\n    return 1"},
            "regression_test": None,
        }
    )
    p2 = Pipeline(
        repo=repo,
        diagnosis_service=DiagnosisService([FakeProvider([noop_json])], project_root=target),
        target_repo_path=target,
    )
    inc2 = Incident(
        route="/f",
        anomaly_type=AnomalyType.STATIC_SCAN,
        severity=Severity.MEDIUM,
        bug_category=BugCategory.UNKNOWN,
        signature="sig-unverified",
        evidence=[{"file": "app.py", "line": 2, "function": "f"}],
    )
    assert p2.handle_incident(inc2) == "needs_attention"
    assert repo.get_incident_bundle(inc2.incident_id)["incident"].status == IncidentStatus.NEEDS_ATTENTION.value

    # 3. All providers fail -> NEEDS_ATTENTION, no exception
    p3 = Pipeline(
        repo=repo,
        diagnosis_service=DiagnosisService([FakeProvider([RuntimeError("down"), RuntimeError("down")])], project_root=target, backoff_base=0.0),
        target_repo_path=target,
    )
    inc3 = Incident(
        route="/f",
        anomaly_type=AnomalyType.STATIC_SCAN,
        severity=Severity.MEDIUM,
        bug_category=BugCategory.UNKNOWN,
        signature="sig-allfail",
        evidence=[{"file": "app.py", "line": 2, "function": "f"}],
    )
    assert p3.handle_incident(inc3) == "needs_attention"
    assert repo.get_incident_bundle(inc3.incident_id)["diagnosis"].provider_used == "none"


def test_budget_guard_skips_llm(tmp_path: Path):
    repo = _make_repo(tmp_path)
    target = tmp_path / "tiny"
    target.mkdir()
    (target / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    provider = FakeProvider([])  # Would raise if called!
    pipeline = Pipeline(
        repo=repo,
        diagnosis_service=DiagnosisService([provider], project_root=target),
        target_repo_path=target,
        config=PipelineConfig(max_llm_calls_per_day=0),
    )
    inc = Incident(
        route="/f",
        anomaly_type=AnomalyType.STATIC_SCAN,
        severity=Severity.MEDIUM,
        bug_category=BugCategory.UNKNOWN,
        signature="sig-budget",
        evidence=[{"file": "app.py", "line": 2, "function": "f"}],
    )
    assert pipeline.handle_incident(inc) == "budget_exceeded"
    assert provider.prompts == []
    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle["incident"].status == IncidentStatus.NEEDS_ATTENTION.value
