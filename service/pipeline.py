from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import queue
import threading
from typing import Dict, Optional

from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.diagnosis.llm_provider import DiagnosisService
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.knowledge.models import DiagnosisRow, IncidentRow
from service.knowledge.repository import (
    KnowledgeRepository,
    RepositoryHistoryProvider,
    _utc_now_iso,
)
from service.resolution.schema import VerificationReport
from service.resolution.verifier import VerifierConfig, verify

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PipelineConfig:
    require_verified: bool = True
    max_incidents_per_hour: int = 20
    max_llm_calls_per_day: int = 100
    signature_cooldown_seconds: int = 300
    verifier_config: Optional[VerifierConfig] = None

    @classmethod
    def from_env(cls) -> "PipelineConfig":
        return cls(
            max_incidents_per_hour=int(os.getenv("MAX_INCIDENTS_PER_HOUR", "20")),
            max_llm_calls_per_day=int(os.getenv("MAX_LLM_CALLS_PER_DAY", "100")),
        )


class PipelineHooks:
    """Extension points for downstream delivery integrations (GitHub PRs, Discord, etc.)."""

    def on_ready_for_review(
        self,
        incident: Incident,
        diagnosis: Diagnosis,
        verification: VerificationReport,
    ) -> None:
        pass

    def on_needs_attention(
        self,
        incident: Incident,
        diagnosis: Optional[Diagnosis],
        verification: Optional[VerificationReport],
    ) -> None:
        pass


def _diagnosis_from_row(row: DiagnosisRow) -> Diagnosis:
    patch = (
        ProposedPatch(function_name=row.patch_function_name, corrected_function=row.patch_source)
        if row.patch_function_name and row.patch_source
        else None
    )
    return Diagnosis(
        diagnosis_id=row.diagnosis_id,
        incident_id=row.incident_id,
        created_at=row.created_at,
        root_cause=row.root_cause,
        confidence=row.confidence,
        proposed_patch=patch,
        reasoning=row.reasoning,
        provider_used=row.provider_used,
        regression_test=row.regression_test,
        model_name=row.model_name,
        prompt_version=row.prompt_version,
        warnings=list(row.warnings or []),
    )


class Pipeline:
    """Orchestrates Incident -> Diagnosis -> Verification -> Knowledge Store."""

    def __init__(
        self,
        repo: KnowledgeRepository,
        diagnosis_service: DiagnosisService,
        target_repo_path: Path | str = ".",
        config: Optional[PipelineConfig] = None,
        hooks: Optional[PipelineHooks] = None,
    ) -> None:
        self.repo = repo
        self.diagnosis_service = diagnosis_service
        self.diagnosis_service.history_provider = RepositoryHistoryProvider(repo)
        self.target_repo_path = Path(target_repo_path)
        self.config = config or PipelineConfig.from_env()
        self.hooks = hooks or PipelineHooks()
        self._last_signature_run: Dict[str, datetime] = {}

    def _safe_hook(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as exc:
            logger.warning("Pipeline hook %s raised %s: %s", getattr(fn, "__name__", fn), type(exc).__name__, exc)

    def _check_budget_and_cooldown(self, incident: Incident) -> Optional[str]:
        now = datetime.now(timezone.utc)
        hour_ago = (now - timedelta(hours=1)).isoformat()
        day_ago = (now - timedelta(days=1)).isoformat()

        if self.repo.count_recent_incidents(hour_ago) > self.config.max_incidents_per_hour:
            return "budget exceeded: max incidents per hour reached"
        if self.repo.count_recent_llm_calls(day_ago) >= self.config.max_llm_calls_per_day:
            return "budget exceeded: max LLM calls per day reached"

        if incident.signature:
            last = self._last_signature_run.get(incident.signature)
            if last is not None and (now - last).total_seconds() < self.config.signature_cooldown_seconds:
                return "budget exceeded: per-signature cooldown active"
            self._last_signature_run[incident.signature] = now
        return None

    def persist(self, incident: Incident) -> bool:
        """Durably record a detected incident (status PENDING). True if it is new and needs work."""
        _, created = self.repo.upsert_incident(incident)
        return created

    def recover(self) -> list[Incident]:
        """Startup recovery: close interrupted runs and return every PENDING incident to requeue."""
        interrupted = self.repo.mark_interrupted_runs()
        pending = [incident_from_row(r) for r in self.repo.list_pending_incidents()]
        if interrupted or pending:
            logger.warning(
                "Recovery: %d interrupted run(s) marked; %d PENDING incident(s) requeued", interrupted, len(pending)
            )
        return pending

    def handle_incident(self, incident: Incident, skip_upsert: bool = False) -> str:
        if not skip_upsert:
            _, created = self.repo.upsert_incident(incident)
            if not created:
                return "deduped"

        run = self.repo.start_run(incident.incident_id)
        try:
            budget_reason = self._check_budget_and_cooldown(incident)
            if budget_reason is not None:
                self._safe_hook(self.hooks.on_needs_attention, incident, None, None)
                self._finish(run.id, incident, IncidentStatus.NEEDS_ATTENTION, "budget_exceeded", error=budget_reason)
                return "budget_exceeded"

            # Resume after a crash: never pay for (or duplicate) a diagnosis an interrupted run saved.
            saved_diag, saved_ver = self.repo.resumable_work(incident.incident_id)
            if saved_diag is not None:
                diagnosis = _diagnosis_from_row(saved_diag)
                logger.info("Resuming incident %s with its saved diagnosis", incident.incident_id)
            else:
                diagnosis = self.diagnosis_service.diagnose(incident)
                self.repo.save_diagnosis(diagnosis)
            self.repo.update_run(run.id, diagnosed_at=_utc_now_iso())

            if diagnosis.proposed_patch is None:
                self._safe_hook(self.hooks.on_needs_attention, incident, diagnosis, None)
                self._finish(run.id, incident, IncidentStatus.NEEDS_ATTENTION, "needs_attention")
                return "needs_attention"

            if saved_ver is not None:
                report = VerificationReport.model_validate(saved_ver.report)
            else:
                report = verify(
                    self.target_repo_path,
                    incident,
                    diagnosis,
                    config=self.config.verifier_config,
                )
                self.repo.save_verification(report)
            self.repo.update_run(run.id, verified_at=_utc_now_iso())

            is_ready = report.status == "verified" or (
                not self.config.require_verified and report.status in ("verified", "unverified")
            )
            # Delivery hooks (proposal bundle, Discord) run BEFORE the final commit: a crash in between
            # leaves the incident PENDING, so recovery redoes them (at-least-once, never half-written).
            if is_ready:
                self._safe_hook(self.hooks.on_ready_for_review, incident, diagnosis, report)
                self._finish(run.id, incident, IncidentStatus.PENDING_APPROVAL, "ready_for_review", ready=True)
                return "ready_for_review"

            self._safe_hook(self.hooks.on_needs_attention, incident, diagnosis, report)
            self._finish(run.id, incident, IncidentStatus.NEEDS_ATTENTION, "needs_attention")
            return "needs_attention"
        except Exception as exc:
            logger.exception("Pipeline error handling incident %s", incident.incident_id)
            error = f"{type(exc).__name__}: {exc}"
            try:
                self.repo.complete_run(run.id, incident.incident_id, IncidentStatus.FAILED, "error", error=error)
            except Exception:
                # The incident can no longer move to FAILED (e.g. it already left PENDING): still close the run.
                self.repo.complete_run(run.id, incident.incident_id, None, "error", error=error)
            return "error"

    def _finish(
        self,
        run_id: int,
        incident: Incident,
        status: IncidentStatus,
        outcome: str,
        error: Optional[str] = None,
        ready: bool = False,
    ) -> None:
        """Final status + run outcome/finished_at in one transaction (see KnowledgeRepository.complete_run)."""
        self.repo.complete_run(run_id, incident.incident_id, status, outcome, error=error, ready=ready)


def incident_from_row(row: IncidentRow) -> Incident:
    return Incident(
        incident_id=row.incident_id,
        created_at=row.created_at,
        route=row.route,
        anomaly_type=AnomalyType(row.anomaly_type),
        severity=Severity(row.severity),
        bug_category=BugCategory(row.bug_category),
        status=IncidentStatus(row.status),
        signature=row.signature,
        evidence=row.evidence or [],
    )


class PipelineWorker:
    """Single background worker thread consuming incidents from a bounded queue."""

    def __init__(self, pipeline: Pipeline, max_queue_size: int = 100) -> None:
        self.pipeline = pipeline
        self._queue: queue.Queue[Optional[tuple[Incident, bool]]] = queue.Queue(maxsize=max_queue_size)
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def enqueue(self, incident: Incident, skip_upsert: bool = False) -> bool:
        try:
            self._queue.put_nowait((incident, skip_upsert))
            return True
        except queue.Full:
            logger.warning(
                "PipelineWorker queue is full; incident %s stays PENDING and is retried on the next restart",
                incident.incident_id,
            )
            return False

    def _run(self) -> None:
        while not self._stop_event.is_set():
            item = self._queue.get()
            try:
                if item is None:
                    return
                incident, skip_upsert = item
                self.pipeline.handle_incident(incident, skip_upsert=skip_upsert)
            except Exception:
                logger.exception("Unhandled error in PipelineWorker")
            finally:
                self._queue.task_done()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="pipeline-worker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._thread is not None:
            self._thread.join(timeout=timeout)
