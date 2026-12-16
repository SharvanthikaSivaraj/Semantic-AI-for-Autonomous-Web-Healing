from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient

from agent.schema import AppEvent
from service.detection.baseline import BaselineStore, parse_event_time
from service.detection.incident import AnomalyType, Incident
from service.detection.rules import IncidentDeduper, evaluate
from service.detection.static_scan import scan_source
from service.diagnosis.code_locator import locate
from service.diagnosis.llm_provider import DiagnosisProvider, DiagnosisService, FakeProvider
from service.diagnosis.schema import Diagnosis
from service.resolution.patch_applier import apply_function_patch
from service.resolution.test_runner import get_test_runner
from service.resolution.verifier import VerifierConfig, verify

CASES_DIR = Path(__file__).resolve().parent / "cases"


@dataclass
class CaseResult:
    case_id: str
    category: str
    in_scope: bool
    detected: bool
    located_right_func: bool
    patch_produced: bool
    patch_parses: bool
    verdict: str
    oracle_pass: bool
    false_incidents: int
    correct_decline: bool
    duration_s: float
    llm_calls: int


def _load_module_from_path(mod_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_triggers_and_collect_events(case_dir: Path, events_file: Path) -> List[AppEvent]:
    old_log = os.environ.get("LOG_FILE_PATH")
    os.environ["LOG_FILE_PATH"] = str(events_file)
    sys.path.insert(0, str(case_dir))
    sys.modules.pop("app", None)
    try:
        app_mod = _load_module_from_path(f"bench_app_{case_dir.name}", case_dir / "app.py")
        trig_mod = _load_module_from_path(f"bench_trig_{case_dir.name}", case_dir / "triggers.py")
        app = app_mod.app
        client = TestClient(app, raise_server_exceptions=False)
        trig_mod.run_triggers(client)
        # Flush the JsonlExporter attached to CaptureMiddleware.
        for mw in getattr(app, "user_middleware", []):
            exporter = mw.kwargs.get("exporter")
            if exporter is not None and hasattr(exporter, "close"):
                exporter.close()
    finally:
        sys.modules.pop("app", None)
        if str(case_dir) in sys.path:
            sys.path.remove(str(case_dir))
        if old_log is None:
            os.environ.pop("LOG_FILE_PATH", None)
        else:
            os.environ["LOG_FILE_PATH"] = old_log

    if not events_file.exists():
        return []
    events: List[AppEvent] = []
    for line in events_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(AppEvent.model_validate_json(line))
    return events


def _detect_incidents(case_dir: Path, events: List[AppEvent], simulate_5min: bool = False) -> List[Incident]:
    store = BaselineStore()
    deduper = IncidentDeduper()
    found: List[Incident] = []

    if simulate_5min and events:
        rng = random.Random(7)
        base_dt = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        sim_events: List[AppEvent] = []
        for i in range(300):
            src = events[i % len(events)]
            sim_events.append(
                src.model_copy(
                    update={
                        "timestamp": (base_dt + timedelta(seconds=i)).isoformat(),
                        "latency_ms": rng.uniform(20.0, 80.0),
                    }
                )
            )
        events = sim_events

    for ev in events:
        incs = evaluate(ev, store)
        has_spike = any(i.anomaly_type == AnomalyType.LATENCY_SPIKE for i in incs)
        ev_time = parse_event_time(ev.timestamp)
        for inc in incs:
            if deduper.check(inc, event_time=ev_time):
                found.append(inc)
        store.update(ev, exclude_latency=has_spike)

    for static_inc in scan_source([case_dir / "app.py"]):
        if deduper.check(static_inc):
            found.append(static_inc)

    return found


def _run_oracle(case_dir: Path, inc: Incident, diag: Diagnosis) -> bool:
    with tempfile.TemporaryDirectory(prefix="oracle_") as tmp_str:
        oracle_dir = Path(tmp_str) / "case"
        shutil.copytree(case_dir, oracle_dir)
        if diag.proposed_patch is not None:
            ctx = locate(inc, oracle_dir)
            if ctx is None:
                return False
            try:
                apply_function_patch(
                    sandbox_path=oracle_dir,
                    relative_file=ctx.file,
                    function_name=diag.proposed_patch.function_name,
                    expected_original_source=ctx.function_source,
                    corrected_function=diag.proposed_patch.corrected_function,
                )
            except Exception:
                return False

        runner = get_test_runner()
        summary = runner.run(oracle_dir, targets=["oracle_tests.py"], timeout=30.0)
        return not summary.timed_out and summary.failed == 0 and summary.errors == 0 and summary.passed > 0


def run_case(
    case_dir: Path,
    offline: bool = False,
    providers: Optional[List[DiagnosisProvider]] = None,
    llm_budget: Optional[Dict[str, int]] = None,
) -> CaseResult:
    start = time.perf_counter()
    case_meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    golden = json.loads((case_dir / "golden_fix.json").read_text(encoding="utf-8"))

    case_id = case_meta["id"]
    category = case_meta["category"]
    expected_func = case_meta["expected_function"]
    in_scope = bool(case_meta["in_scope"])
    is_negative = category == "none"

    with tempfile.TemporaryDirectory(prefix=f"bench_{case_id}_") as tmp_str:
        work_dir = Path(tmp_str) / case_id
        shutil.copytree(case_dir, work_dir)
        events = _run_triggers_and_collect_events(work_dir, Path(tmp_str) / "events.jsonl")
        incidents = _detect_incidents(work_dir, events, simulate_5min=is_negative)

        if is_negative:
            return CaseResult(
                case_id=case_id,
                category=category,
                in_scope=False,
                detected=len(incidents) > 0,
                located_right_func=False,
                patch_produced=False,
                patch_parses=False,
                verdict="none",
                oracle_pass=len(incidents) == 0,
                false_incidents=len(incidents),
                correct_decline=len(incidents) == 0,
                duration_s=time.perf_counter() - start,
                llm_calls=0,
            )

        if not incidents:
            return CaseResult(
                case_id=case_id,
                category=category,
                in_scope=in_scope,
                detected=False,
                located_right_func=False,
                patch_produced=False,
                patch_parses=False,
                verdict="none",
                oracle_pass=False,
                false_incidents=0,
                correct_decline=not in_scope,
                duration_s=time.perf_counter() - start,
                llm_calls=0,
            )

        inc = incidents[0]
        ctx = locate(inc, work_dir)
        located_ok = bool(ctx and ctx.function_name == expected_func)

        llm_calls = 0
        if offline:
            patch_payload = (
                {
                    "function_name": golden["function_name"],
                    "corrected_function": golden["corrected_function"],
                }
                if golden.get("corrected_function")
                else None
            )
            fake_resp = json.dumps(
                {
                    "root_cause": f"Offline golden diagnosis for {case_id}.",
                    "reasoning": "Offline benchmark mode.",
                    "confidence": 0.95 if patch_payload else 0.1,
                    "proposed_patch": patch_payload,
                    "regression_test": None,
                }
            )
            diag_svc = DiagnosisService([FakeProvider([fake_resp], name="offline")], project_root=work_dir)
            diag = diag_svc.diagnose(inc)
        else:
            if llm_budget is not None and llm_budget["used"] >= llm_budget["max"]:
                diag = Diagnosis(
                    incident_id=inc.incident_id,
                    root_cause="Budget exceeded",
                    confidence=0.0,
                    proposed_patch=None,
                    reasoning="Benchmark LLM budget reached",
                    provider_used="none",
                )
            else:
                diag_svc = DiagnosisService(providers or [], project_root=work_dir)
                diag = diag_svc.diagnose(inc)
                llm_calls = 1
                if llm_budget is not None:
                    llm_budget["used"] += 1

        patch_produced = diag.proposed_patch is not None
        ver = verify(
            work_dir,
            inc,
            diag,
            config=VerifierConfig(test_targets=["tests"]),
        )
        patch_parses = any(c.name == "syntax" and c.ok for c in ver.checks)
        oracle_ok = _run_oracle(work_dir, inc, diag) if patch_produced else False

        return CaseResult(
            case_id=case_id,
            category=category,
            in_scope=in_scope,
            detected=True,
            located_right_func=located_ok,
            patch_produced=patch_produced,
            patch_parses=patch_parses,
            verdict=ver.status,
            oracle_pass=oracle_ok,
            false_incidents=0,
            correct_decline=(not in_scope and ver.status != "verified"),
            duration_s=time.perf_counter() - start,
            llm_calls=llm_calls,
        )


def compute_aggregate(results: List[CaseResult]) -> Dict[str, Any]:
    in_scope = [r for r in results if r.in_scope]
    oos = [r for r in results if not r.in_scope and r.category != "none"]
    neg = [r for r in results if r.category == "none"]

    verified = [r for r in in_scope if r.verdict == "verified"]
    oracle_passed = [r for r in in_scope if r.oracle_pass]

    fp = sum(1 for r in verified if not r.oracle_pass)
    fn = sum(1 for r in oracle_passed if r.verdict != "verified")

    durations = sorted(r.duration_s for r in in_scope)
    median_s = durations[len(durations) // 2] if durations else 0.0

    return {
        "total_cases": len(results),
        "in_scope_cases": len(in_scope),
        "detected": sum(1 for r in in_scope if r.detected),
        "located": sum(1 for r in in_scope if r.located_right_func),
        "patches_produced": sum(1 for r in in_scope if r.patch_produced),
        "patches_parse": sum(1 for r in in_scope if r.patch_parses),
        "verified": len(verified),
        "oracle_pass": sum(1 for r in in_scope if r.oracle_pass),
        "verifier_fp_rate": (fp / len(verified)) if verified else 0.0,
        "verifier_fn_rate": (fn / len(oracle_passed)) if oracle_passed else 0.0,
        "false_incident_count": sum(r.false_incidents for r in neg),
        "correct_decline_rate": (sum(1 for r in oos if r.correct_decline) / len(oos)) if oos else 1.0,
        "median_seconds": round(median_s, 3),
        "llm_calls": sum(r.llm_calls for r in results),
    }


def results_to_dicts(results: List[CaseResult]) -> List[Dict[str, Any]]:
    return [asdict(r) for r in results]
