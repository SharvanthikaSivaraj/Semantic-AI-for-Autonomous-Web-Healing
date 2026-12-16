from collections import deque
from contextlib import asynccontextmanager
import hmac
import json
import logging
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Deque, Dict, List, Literal, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.openapi.docs import get_redoc_html, get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from service.delivery.discord_notifier import DiscordNotifier
from service.delivery.hooks import DeliveryHooks
from service.delivery.proposals import ProposalWriter, check_applicable
from service.delivery.trace_format import (
    display_path,
    format_trace_for_humans,
    human_evidence,
    raw_evidence,
    scrub_paths,
)
from service.detection.incident import AnomalyType, Incident, IncidentStatus
from service.detection.baseline import parse_event_time
from service.detection.static_scan import scan_source
from service.detection.watcher import EventWatcher
from service.diagnosis.context_builder import redact
from service.diagnosis.gemini_provider import GeminiProvider
from service.diagnosis.groq_provider import GroqProvider
from service.diagnosis.llm_provider import DiagnosisService
from service.key_policy import service_api_key_error, service_api_key_problem
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.models import DiagnosisRow, IncidentRow, ReviewRow, VerificationRow, WatchRow
from service.knowledge.repository import (
    IncidentNotFound,
    InvalidTransition,
    KnowledgeRepository,
)
from service.monitor import MonitorConfig, ResolutionMonitor
from service.resolution.verifier import check_runner_environment
from service.resolution.test_runner import docker_usable, unsafe_runner_allowed
from service.scope import excluded_dirs, test_paths
from service.pipeline import Pipeline, PipelineConfig, PipelineHooks, PipelineWorker, incident_from_row

logger = logging.getLogger(__name__)


class ApproveRequest(BaseModel):
    reviewer: str = Field(default="human", min_length=1, max_length=100)


class RejectRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=1000)
    reviewer: str = Field(default="human", min_length=1, max_length=100)


class OutcomeRequest(BaseModel):
    decision: Literal["merged", "rejected", "approved"]
    reason: Optional[str] = Field(default=None, max_length=1000)
    pr_url: Optional[str] = Field(default=None, max_length=500)
    reviewer: str = Field(default="github", min_length=1, max_length=100)


def _serialize_incident(row: IncidentRow, project_root: Path, raw: bool = False) -> Dict[str, Any]:
    """Evidence is shown human-readable (project frames, repo-relative paths) unless raw=True, which
    keeps the original trace and paths but still redacts secrets (authenticated endpoints only)."""
    evidence = raw_evidence(row.evidence or []) if raw else human_evidence(row.evidence or [], project_root)
    return {
        "incident_id": row.incident_id,
        "created_at": row.created_at,
        "last_seen_at": row.last_seen_at,
        "route": row.route,
        "anomaly_type": row.anomaly_type,
        "severity": row.severity,
        "bug_category": row.bug_category,
        "status": row.status,
        "signature": row.signature,
        "occurrence_count": row.occurrence_count,
        "evidence": evidence,
    }


def _serialize_diagnosis(row: Optional[DiagnosisRow]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return {
        "diagnosis_id": row.diagnosis_id,
        "incident_id": row.incident_id,
        "created_at": row.created_at,
        "root_cause": row.root_cause,
        "confidence": row.confidence,
        "reasoning": row.reasoning,
        "provider_used": row.provider_used,
        "model_name": row.model_name,
        "prompt_version": row.prompt_version,
        "patch_function_name": row.patch_function_name,
        "patch_source": row.patch_source,
        "regression_test": row.regression_test,
        "warnings": row.warnings,
    }


def _serialize_verification(row: Optional[VerificationRow]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return {
        "id": row.id,
        "incident_id": row.incident_id,
        "diagnosis_id": row.diagnosis_id,
        "created_at": row.created_at,
        "status": row.status,
        "diff": row.diff,
        "report": row.report,
        "duration_s": row.duration_s,
    }


def _serialize_review(row: ReviewRow) -> Dict[str, Any]:
    return {
        "id": row.id,
        "incident_id": row.incident_id,
        "decision": row.decision,
        "reason": row.reason,
        "reviewer": row.reviewer,
        "pr_url": row.pr_url,
        "decided_at": row.decided_at,
    }


def _serialize_watch(row: Optional[WatchRow]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return {
        "incident_id": row.incident_id,
        "signature": row.signature,
        "route": row.route,
        "anomaly_type": row.anomaly_type,
        "started_at": row.started_at,
        "last_event_at": row.last_event_at,
        "last_scan_at": row.last_scan_at,
        "successes_since": row.successes_since,
        "recurrences": row.recurrences,
        "deadline": row.deadline,
        "state": row.state,
    }


def create_app(
    db_path: Optional[str | Path] = None,
    target_repo_path: Optional[str | Path] = None,
    proposals_dir: Optional[str | Path] = None,
    diagnosis_service: Optional[DiagnosisService] = None,
    pipeline_config: Optional[PipelineConfig] = None,
    hooks: Optional[PipelineHooks] = None,
    enable_watcher: bool = True,
    demo_mode: Optional[bool] = None,
    public_rate_limit_per_min: int = 60,
) -> FastAPI:
    """Application factory for the Autonomous Web Healing service."""
    load_dotenv()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        api_key = os.getenv("SERVICE_API_KEY", "")
        key_problem = service_api_key_problem(api_key)
        if key_problem is not None:
            message = service_api_key_error(key_problem)
            logger.error(message)
            raise RuntimeError(message)

        env_problem = check_runner_environment()
        if env_problem:
            logger.warning("Verification environment problem (verification will return 'error'): %s", env_problem)
        app.state.env_check = {
            "verification_ready": env_problem is None,
            "runner": "container" if docker_usable() else ("process-only" if unsafe_runner_allowed() else "unavailable"),
            "problem": env_problem,
        }
        resolved_target = Path(target_repo_path or os.getenv("TARGET_APP_PATH") or ".")
        log_path = Path(os.getenv("LOG_FILE_PATH") or "events.jsonl")

        engine = create_db_engine(db_path)
        init_db(engine)
        repo = KnowledgeRepository(create_session_factory(engine))

        diag_svc = diagnosis_service or DiagnosisService(
            providers=[GeminiProvider(), GroqProvider()],
            project_root=resolved_target,
        )
        providers_info = [
            {"name": getattr(p, "name", "?"), "model": getattr(p, "model_name", None), "available": p.is_available()}
            for p in getattr(diag_svc, "providers", [])
        ]
        app.state.diagnostics = {
            "runner": app.state.env_check["runner"],
            "verification_ready": app.state.env_check["verification_ready"],
            "runner_problem": redact(env_problem) if env_problem else None,
            "llm_providers": providers_info,
            "target_app_path": str(resolved_target.resolve()),
            "test_paths": test_paths(resolved_target),
            "excluded_dirs": excluded_dirs(),
            "event_log": str(log_path.resolve()),
            "watcher_enabled": enable_watcher,
            "debug_docs": debug_docs,
            "python": sys.version.split()[0],
        }
        warning_codes = []
        if env_problem:
            warning_codes.append(
                "runner_unavailable" if app.state.env_check["runner"] == "unavailable" else "runner_preflight_failed"
            )
        if app.state.env_check["runner"] == "process-only":
            warning_codes.append("process_only_isolation")
        if not any(p["available"] for p in providers_info):
            warning_codes.append("no_llm_provider")
        app.state.health = {
            "status": "ok",
            "verification_ready": env_problem is None,
            "llm_available": any(p["available"] for p in providers_info),
            "warnings": warning_codes,
        }
        proposal_writer = ProposalWriter(
            proposals_dir=proposals_dir,
            target_repo_path=resolved_target,
        )
        resolved_hooks = hooks or DeliveryHooks(
            proposal_writer=proposal_writer,
            discord=DiscordNotifier(project_root=resolved_target),
        )
        monitor = ResolutionMonitor(
            repo=repo,
            config=MonitorConfig.from_env(),
            target_repo_path=resolved_target,
            on_fix_failed=lambda inc_row, _w: resolved_hooks.on_needs_attention(
                incident_from_row(inc_row), None, None
            )
            if hasattr(resolved_hooks, "on_needs_attention")
            else None,
        )
        pipeline = Pipeline(
            repo=repo,
            diagnosis_service=diag_svc,
            target_repo_path=resolved_target,
            config=pipeline_config,
            hooks=resolved_hooks,
        )
        worker = PipelineWorker(pipeline)
        # Crash recovery before any new work: interrupted runs are closed and every PENDING incident
        # (persisted but never finished) is processed again; saved diagnoses are reused, not redone.
        for pending_inc in pipeline.recover():
            worker.enqueue(pending_inc, skip_upsert=True)
        worker.start()

        stop_watcher = threading.Event()
        watcher_thread: Optional[threading.Thread] = None

        if enable_watcher:
            state_key = str(log_path.resolve())

            def _on_incident(inc: Incident) -> None:
                # Replay guard: an event at or before the last time we saw this signature was already
                # handled in an earlier run (only possible when replaying with WATCH_FROM_START=1).
                if inc.anomaly_type != AnomalyType.STATIC_SCAN:
                    seen = repo.latest_seen_for_signature(inc.signature)
                    if seen and parse_event_time(inc.created_at) <= parse_event_time(seen):
                        return
                # Persist (PENDING) before enqueueing; the watcher saves its log offset only after this
                # returns, so a crash at any point loses nothing and duplicates nothing.
                if pipeline.persist(inc):
                    worker.enqueue(inc, skip_upsert=True)

            watcher = EventWatcher(
                log_path=log_path,
                on_incident=_on_incident,
                on_event=monitor.process_event,
                from_start=os.getenv("WATCH_FROM_START", "0") == "1",
                saved_position=repo.get_watcher_state(state_key),
                on_position=lambda inode, offset: repo.save_watcher_state(state_key, inode, offset),
            )
            for static_inc in scan_source([resolved_target]):
                if pipeline.persist(static_inc):
                    worker.enqueue(static_inc, skip_upsert=True)

            def _watch_loop() -> None:
                while not stop_watcher.is_set():
                    try:
                        watcher.poll_once()
                        monitor.check_static_watches()
                    except Exception:
                        logger.exception("Watcher poll error")
                    stop_watcher.wait(watcher.poll_interval)

            watcher_thread = threading.Thread(target=_watch_loop, name="event-watcher", daemon=True)
            watcher_thread.start()

        app.state.api_key = api_key
        app.state.repo = repo
        app.state.pipeline = pipeline
        app.state.worker = worker
        app.state.target_repo_path = resolved_target
        app.state.proposal_writer = proposal_writer
        app.state.delivery_hooks = resolved_hooks
        app.state.monitor = monitor
        app.state.demo_mode = (
            demo_mode if demo_mode is not None else (os.getenv("DEMO_MODE", "0") == "1")
        )
        app.state.public_rate_times: Deque[float] = deque()
        app.state.public_rate_lock = threading.Lock()

        try:
            yield
        finally:
            stop_watcher.set()
            if watcher_thread is not None:
                watcher_thread.join(timeout=2.0)
            worker.stop(timeout=5.0)
            engine.dispose()

    # Interactive API docs are off by default; DEBUG_DOCS=1 serves them behind X-API-Key (see below).
    debug_docs = os.getenv("DEBUG_DOCS", "0").strip() == "1"
    app = FastAPI(
        title="Autonomous Web Healing Service",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def require_api_key(x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")) -> None:
        expected = getattr(app.state, "api_key", "")
        if not x_api_key or not expected or not hmac.compare_digest(x_api_key, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")

    def require_not_demo() -> None:
        if getattr(app.state, "demo_mode", False):
            raise HTTPException(status_code=403, detail="Action disabled in read-only DEMO_MODE")

    def require_demo_public() -> None:
        # Public read-only endpoints exist only in DEMO_MODE=1; otherwise they do not exist (404).
        if not getattr(app.state, "demo_mode", False):
            raise HTTPException(status_code=404, detail="Not Found")

    def check_public_rate_limit() -> None:
        now = time.monotonic()
        with app.state.public_rate_lock:
            times: Deque[float] = app.state.public_rate_times
            while times and (now - times[0]) > 60.0:
                times.popleft()
            if len(times) >= public_rate_limit_per_min:
                raise HTTPException(status_code=429, detail="Public rate limit exceeded")
            times.append(now)

    @app.get("/health")
    def health() -> Dict[str, Any]:
        # Unauthenticated: liveness plus status booleans and generic warning codes only. No paths,
        # env values or versions; details live behind the key at /diagnostics.
        return getattr(app.state, "health", None) or {"status": "ok"}

    @app.get("/diagnostics", dependencies=[Depends(require_api_key)])
    def diagnostics() -> Dict[str, Any]:
        return {**app.state.health, **app.state.diagnostics}

    @app.get(
        "/public/incidents",
        dependencies=[Depends(require_demo_public), Depends(check_public_rate_limit)],
    )
    def public_incidents(
        limit: int = Query(default=20, ge=1, le=50),
    ) -> List[Dict[str, Any]]:
        rows = app.state.repo.list_incidents(limit=limit, offset=0)
        root = app.state.target_repo_path
        out: List[Dict[str, Any]] = []
        for r in rows:
            bundle = app.state.repo.get_incident_bundle(r.incident_id)
            diag = bundle.get("diagnosis") if bundle else None
            ver = bundle.get("verification") if bundle else None
            out.append(
                {
                    "incident_id": r.incident_id,
                    "created_at": r.created_at,
                    "route": r.route,
                    "anomaly_type": r.anomaly_type,
                    "severity": r.severity,
                    "bug_category": r.bug_category,
                    "status": r.status,
                    "occurrence_count": r.occurrence_count,
                    "root_cause": redact(scrub_paths(diag.root_cause, root)) if diag else None,
                    "verification_status": ver.status if ver else None,
                    "diff": redact(scrub_paths(ver.diff, root)) if (ver and ver.diff) else None,
                }
            )
        return out

    @app.get(
        "/public/stats",
        dependencies=[Depends(require_demo_public), Depends(check_public_rate_limit)],
    )
    def public_stats() -> Dict[str, Any]:
        return app.state.repo.stats()

    @app.get("/incidents", dependencies=[Depends(require_api_key)])
    def list_incidents(
        status: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> List[Dict[str, Any]]:
        rows = app.state.repo.list_incidents(status=status, limit=limit, offset=offset)
        return [_serialize_incident(r, app.state.target_repo_path) for r in rows]

    @app.get("/incidents/{incident_id}", dependencies=[Depends(require_api_key)])
    def get_incident(
        incident_id: str,
        raw: bool = Query(default=False, description="1 = original (still redacted) stack traces and paths"),
    ) -> Dict[str, Any]:
        bundle = app.state.repo.get_incident_bundle(incident_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return {
            "incident": _serialize_incident(bundle["incident"], app.state.target_repo_path, raw=raw),
            "diagnosis": _serialize_diagnosis(bundle["diagnosis"]),
            "verification": _serialize_verification(bundle["verification"]),
            "reviews": [_serialize_review(r) for r in bundle["reviews"]],
            "watch": _serialize_watch(bundle.get("watch")),
            "monitor_min_requests": app.state.monitor.config.min_requests,
            "monitor_window_minutes": app.state.monitor.config.window_minutes,
        }

    @app.get("/incidents/{incident_id}/proposal", dependencies=[Depends(require_api_key)])
    def get_incident_proposal(incident_id: str) -> Dict[str, Any]:
        bundle = app.state.repo.get_incident_bundle(incident_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident not found")

        short_id = incident_id[:8]
        bundle_dir = app.state.proposal_writer.proposals_dir / short_id
        patch_path = bundle_dir / "fix.patch"
        report_path = bundle_dir / "REPORT.md"
        meta_path = bundle_dir / "meta.json"
        if not patch_path.is_file() or not report_path.is_file():
            raise HTTPException(status_code=404, detail="Proposal bundle not found")

        reg_path = bundle_dir / "regression_test.py"
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
        applicable, detail = check_applicable(bundle_dir, app.state.target_repo_path)
        trace = next(
            (ev["stack_trace"] for ev in reversed(bundle["incident"].evidence or [])
             if isinstance(ev, dict) and ev.get("stack_trace")),
            None,
        )
        return {
            "incident_id": incident_id,
            "proposal_dir": display_path(bundle_dir, app.state.target_repo_path),
            "stack_trace": format_trace_for_humans(trace, app.state.target_repo_path) if trace else None,
            "fix_patch": patch_path.read_text(encoding="utf-8"),
            "report_md": report_path.read_text(encoding="utf-8"),
            "regression_test": reg_path.read_text(encoding="utf-8") if reg_path.is_file() else None,
            "meta": meta,
            "applicable": applicable,
            "applicability_detail": detail,
        }

    @app.post(
        "/incidents/{incident_id}/approve",
        dependencies=[Depends(require_api_key), Depends(require_not_demo)],
    )
    def approve_incident(
        incident_id: str,
        body: ApproveRequest = ApproveRequest(),
    ) -> Dict[str, Any]:
        """Record human approval ('I reviewed this and accept/applied it myself'); never modifies repo."""
        bundle = app.state.repo.get_incident_bundle(incident_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if bundle["incident"].status != IncidentStatus.PENDING_APPROVAL.value:
            raise HTTPException(status_code=409, detail="Incident is not PENDING_APPROVAL")

        review = app.state.repo.record_review(
            incident_id=incident_id,
            decision="approved",
            reviewer=body.reviewer,
        )
        updated = app.state.repo.set_status(incident_id, IncidentStatus.APPROVED)
        app.state.monitor.start_watch(updated)
        if hasattr(app.state.delivery_hooks, "on_review_outcome"):
            app.state.delivery_hooks.on_review_outcome(
                incident_id=incident_id,
                decision="approved",
                reviewer=body.reviewer,
            )
        return {"incident": _serialize_incident(updated, app.state.target_repo_path), "review": _serialize_review(review)}

    @app.post(
        "/incidents/{incident_id}/reject",
        dependencies=[Depends(require_api_key), Depends(require_not_demo)],
    )
    def reject_incident(
        incident_id: str,
        body: RejectRequest,
    ) -> Dict[str, Any]:
        """Record human rejection with reason; never modifies repo."""
        bundle = app.state.repo.get_incident_bundle(incident_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if bundle["incident"].status != IncidentStatus.PENDING_APPROVAL.value:
            raise HTTPException(status_code=409, detail="Incident is not PENDING_APPROVAL")

        review = app.state.repo.record_review(
            incident_id=incident_id,
            decision="rejected",
            reason=body.reason,
            reviewer=body.reviewer,
        )
        updated = app.state.repo.set_status(incident_id, IncidentStatus.REJECTED)
        if hasattr(app.state.delivery_hooks, "on_review_outcome"):
            app.state.delivery_hooks.on_review_outcome(
                incident_id=incident_id,
                decision="rejected",
                reason=body.reason,
                reviewer=body.reviewer,
            )
        return {"incident": _serialize_incident(updated, app.state.target_repo_path), "review": _serialize_review(review)}

    @app.post(
        "/incidents/{incident_id}/outcome",
        dependencies=[Depends(require_api_key), Depends(require_not_demo)],
    )
    def record_outcome(incident_id: str, body: OutcomeRequest) -> Dict[str, Any]:
        target_map = {
            "merged": IncidentStatus.RESOLVED,
            "rejected": IncidentStatus.REJECTED,
            "approved": IncidentStatus.APPROVED,
        }
        target_status = target_map[body.decision]
        try:
            updated = app.state.repo.set_status(incident_id, target_status)
        except IncidentNotFound:
            raise HTTPException(status_code=404, detail="Incident not found")
        except InvalidTransition as exc:
            raise HTTPException(status_code=409, detail=str(exc))

        review = app.state.repo.record_review(
            incident_id=incident_id,
            decision=body.decision,
            reason=body.reason,
            reviewer=body.reviewer,
            pr_url=body.pr_url,
        )
        return {"incident": _serialize_incident(updated, app.state.target_repo_path), "review": _serialize_review(review)}

    @app.post(
        "/incidents/{incident_id}/rerun",
        dependencies=[Depends(require_api_key), Depends(require_not_demo)],
    )
    def rerun_incident(incident_id: str) -> Dict[str, Any]:
        bundle = app.state.repo.get_incident_bundle(incident_id)
        if bundle is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if bundle["incident"].status != IncidentStatus.NEEDS_ATTENTION.value:
            raise HTTPException(status_code=409, detail="Incident must be NEEDS_ATTENTION to rerun")

        updated = app.state.repo.set_status(incident_id, IncidentStatus.PENDING)
        app.state.worker.enqueue(incident_from_row(updated), skip_upsert=True)
        return {"incident": _serialize_incident(updated, app.state.target_repo_path), "queued": True}

    @app.get("/stats", dependencies=[Depends(require_api_key)])
    def get_stats() -> Dict[str, Any]:
        return app.state.repo.stats()

    if debug_docs:
        @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(require_api_key)])
        def openapi_json() -> JSONResponse:
            return JSONResponse(app.openapi())

        @app.get("/docs", include_in_schema=False, dependencies=[Depends(require_api_key)])
        def swagger_docs() -> HTMLResponse:
            return get_swagger_ui_html(openapi_url="/openapi.json", title=f"{app.title} - docs")

        @app.get("/redoc", include_in_schema=False, dependencies=[Depends(require_api_key)])
        def redoc_docs() -> HTMLResponse:
            return get_redoc_html(openapi_url="/openapi.json", title=f"{app.title} - ReDoc")

    return app


app = create_app()


if __name__ == "__main__":
    import argparse

    import uvicorn

    _parser = argparse.ArgumentParser(description="Run the healing service.")
    _parser.add_argument(
        "--from-start",
        action="store_true",
        help="Replay the whole event log on start (default: resume from the saved position, else the end).",
    )
    if _parser.parse_args().from_start:
        os.environ["WATCH_FROM_START"] = "1"
    uvicorn.run("service.main:app", host="127.0.0.1", port=8100)
