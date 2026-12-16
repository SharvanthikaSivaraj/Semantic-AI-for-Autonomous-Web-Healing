"""Try the whole pipeline on the demo app WITHOUT API keys.

Hand-written golden fixes (tests/fixtures/golden_patches.json) stand in for the LLM, so this shows
the plumbing (capture -> detect -> locate -> verify -> proposal bundle), NOT model quality.

    python scripts/demo_offline.py --allow-process-only

Everything it writes (event log, demo database, knowledge store, proposal bundles) goes to a fresh
temporary directory that it prints; your repository is never modified.
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

LABEL = "OFFLINE DEMO: golden hand-written fixes stand in for the LLM. This is NOT a model-quality result."


def _parse_args(argv: Optional[List[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--allow-process-only",
        action="store_true",
        help="Without Docker, run verification as process-only for this demo "
        "(same as ALLOW_UNSAFE_SUBPROCESS_RUNNER=1; the patches are the trusted golden fixes).",
    )
    parser.add_argument("--out", default=None, help="Output directory (default: a new temporary directory).")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = _parse_args(argv)
    out = Path(args.out).resolve() if args.out else Path(tempfile.mkdtemp(prefix="webheal_demo_"))
    out.mkdir(parents=True, exist_ok=True)

    # The demo app reads these at import time: keep its database and event log out of the repo.
    os.environ["DEMO_DB_PATH"] = str(out / "demo.db")
    os.environ["LOG_FILE_PATH"] = str(out / "events.jsonl")
    os.environ.setdefault("TEST_PATHS", "demo_app/tests")
    if args.allow_process_only:
        os.environ["ALLOW_UNSAFE_SUBPROCESS_RUNNER"] = "1"

    print("=" * 100)
    print(LABEL)
    print("=" * 100)

    from service.resolution.verifier import check_runner_environment

    problem = check_runner_environment()
    if problem:
        print(f"\nCannot verify patches on this machine:\n  {problem}", file=sys.stderr)
        print("\nRe-run with --allow-process-only (no Docker needed) after `pip install -e .`.", file=sys.stderr)
        return 2

    from fastapi.testclient import TestClient

    from demo_app.main import app as demo_app
    from service.delivery.discord_notifier import DiscordNotifier
    from service.delivery.hooks import DeliveryHooks
    from service.delivery.proposals import ProposalWriter
    from service.detection.incident import Incident
    from service.detection.static_scan import scan_source
    from service.detection.watcher import EventWatcher
    from service.diagnosis.code_locator import locate
    from service.diagnosis.llm_provider import DiagnosisService, FakeProvider
    from service.knowledge.database import create_db_engine, create_session_factory, init_db
    from service.knowledge.repository import KnowledgeRepository
    from service.pipeline import Pipeline, PipelineConfig

    golden = json.loads((REPO_ROOT / "tests" / "fixtures" / "golden_patches.json").read_text(encoding="utf-8"))
    by_function: Dict[str, tuple[str, dict]] = {
        spec["function_name"]: (bug_id, spec) for bug_id, spec in golden["golden"].items()
    }

    class GoldenDiagnosisService(DiagnosisService):
        """Answers with the golden fix for the located function, through the normal validation path."""

        def diagnose(self, incident: Incident):
            ctx = locate(incident, self.project_root)
            bug_id, spec = by_function.get(ctx.function_name, (None, None)) if ctx else (None, None)
            payload = {
                "root_cause": f"{bug_id}: golden hand-written fix (no LLM was called)." if spec else "Unknown",
                "reasoning": "Offline demo: the fix comes from tests/fixtures/golden_patches.json.",
                "confidence": 1.0 if spec else 0.0,
                "proposed_patch": {"function_name": spec["function_name"], "corrected_function": spec["corrected_function"]}
                if spec else None,
                "regression_test": spec.get("regression_test") if spec else None,
            }
            self.providers = [FakeProvider([json.dumps(payload)], name="golden-fixture", model_name="none (not an LLM)")]
            return super().diagnose(incident)

    # 1. Capture: drive the demo app in-process (normal traffic, then BUG-02 and BUG-03).
    print("\n[1/4] Sending traffic to the demo app (captured to the event log)...")
    with TestClient(demo_app, raise_server_exceptions=False) as client:
        for _ in range(3):
            client.get("/products")
            client.post("/orders", params={"product_id": 1, "quantity": 1})
            client.get("/report")
        client.post("/orders", params={"product_id": 9999, "quantity": 1})  # BUG-02
        client.get("/orders/9999")  # BUG-03
    for mw in getattr(demo_app, "user_middleware", []):
        exporter = mw.kwargs.get("exporter")
        if exporter is not None and hasattr(exporter, "close"):
            exporter.close()

    # 2. Detect: runtime anomalies from the log + the AST static scan (BUG-01, BUG-04, BUG-05).
    incidents: List[Incident] = []
    EventWatcher(out / "events.jsonl", on_incident=incidents.append, from_start=True).poll_once()
    incidents += scan_source([REPO_ROOT])
    print(f"[2/4] Detected {len(incidents)} incident(s).")

    # 3 + 4. Diagnose (golden), verify in a sandbox copy, write proposal bundles.
    engine = create_db_engine(out / "knowledge.db")
    init_db(engine)
    repo = KnowledgeRepository(create_session_factory(engine))
    proposals = out / "proposals"
    pipeline = Pipeline(
        repo=repo,
        diagnosis_service=GoldenDiagnosisService([], project_root=REPO_ROOT),
        target_repo_path=REPO_ROOT,
        config=PipelineConfig(signature_cooldown_seconds=0),
        hooks=DeliveryHooks(ProposalWriter(proposals, REPO_ROOT), DiscordNotifier(webhook_url="", dry_run=False)),
    )
    print("[3/4] Verifying each fix in a temporary copy (runs the demo app's tests before and after)...")
    rows = []
    for inc in incidents:
        outcome = pipeline.handle_incident(inc)
        bundle = repo.get_incident_bundle(inc.incident_id)
        ver = bundle["verification"] if bundle else None
        rows.append((inc, outcome, ver.status if ver else "-", ver.report.get("isolation") if ver else None))

    print("[4/4] Results:\n")
    print(f"  {'route':<22}{'detected by':<16}{'outcome':<20}{'verification':<14}proposal")
    for inc, outcome, status, isolation in rows:
        bundle_dir = proposals / inc.incident_id[:8]
        where = str(bundle_dir) if (bundle_dir / "fix.patch").exists() else "-"
        print(f"  {inc.route:<22}{inc.anomaly_type.value:<16}{outcome:<20}{status:<14}{where}")
    isolations = {iso for *_, iso in rows if iso}
    print(f"\n  Isolation used: {', '.join(sorted(isolations)) or 'n/a'}")
    print(f"\nProposal bundles: {proposals}")
    print("Each bundle has fix.patch, REPORT.md, meta.json (and regression_test.py when there is one).")
    print("To try one on your checkout (from the repository root):")
    print(f"  git apply --check {proposals}/<id>/fix.patch && git apply {proposals}/<id>/fix.patch")
    print("  git apply -R ... undoes it.")
    print(f"\n{LABEL}")
    return 0 if any(outcome == "ready_for_review" for _, outcome, _, _ in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
