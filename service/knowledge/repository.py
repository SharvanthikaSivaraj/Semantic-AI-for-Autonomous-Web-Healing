from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import desc, func
from sqlalchemy.orm import Session, sessionmaker

from service.detection.baseline import parse_event_time
from service.detection.incident import Incident, IncidentStatus
from service.diagnosis.schema import Diagnosis
from service.faults import fault_point
from service.knowledge.database import session_scope
from service.knowledge.models import (
    DiagnosisRow,
    IncidentRow,
    PipelineRunRow,
    ReviewRow,
    VerificationRow,
    WatcherStateRow,
    WatchRow,
)
from service.resolution.schema import VerificationReport


class InvalidTransition(Exception):
    """Raised when an incident status transition is not permitted."""


class IncidentNotFound(Exception):
    """Raised when an incident_id does not exist in the Knowledge Store."""


OPEN_STATUSES: Set[str] = {
    IncidentStatus.PENDING.value,
    IncidentStatus.PENDING_APPROVAL.value,
    IncidentStatus.NEEDS_ATTENTION.value,
}

TRANSITIONS: Dict[str, Set[str]] = {
    IncidentStatus.PENDING.value: {
        IncidentStatus.PENDING_APPROVAL.value,
        IncidentStatus.NEEDS_ATTENTION.value,
        IncidentStatus.FAILED.value,
    },
    IncidentStatus.PENDING_APPROVAL.value: {
        IncidentStatus.APPROVED.value,
        IncidentStatus.REJECTED.value,
    },
    IncidentStatus.APPROVED.value: {
        IncidentStatus.RESOLVED.value,
        IncidentStatus.REJECTED.value,
        IncidentStatus.FIX_FAILED.value,
    },
    IncidentStatus.NEEDS_ATTENTION.value: {
        IncidentStatus.PENDING.value,
        IncidentStatus.REJECTED.value,
    },
    IncidentStatus.REJECTED.value: set(),
    IncidentStatus.RESOLVED.value: set(),
    IncidentStatus.FIX_FAILED.value: set(),
    IncidentStatus.FAILED.value: set(),
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _percentile(sorted_vals: List[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = q * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _build_patch_summary(diag: Optional[DiagnosisRow], ver: Optional[VerificationRow]) -> str:
    func_name = diag.patch_function_name if diag else None
    header = f"function: {func_name}" if func_name else "function: unknown"
    raw = ""
    if ver and ver.diff:
        raw = ver.diff
    elif diag and diag.patch_source:
        raw = diag.patch_source
    if not raw:
        return header
    lines = [line for line in raw.splitlines() if line.strip()][:14]
    return "\n".join([header] + lines)


class KnowledgeRepository:
    """Data-access layer for incidents, diagnoses, verifications, reviews, and pipeline runs."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self.session_factory = session_factory

    def upsert_incident(self, incident: Incident) -> Tuple[IncidentRow, bool]:
        with session_scope(self.session_factory) as session:
            by_id = session.get(IncidentRow, incident.incident_id)
            if by_id is not None:
                return by_id, False

            if incident.signature:
                existing = (
                    session.query(IncidentRow)
                    .filter(
                        IncidentRow.signature == incident.signature,
                        IncidentRow.status.in_(OPEN_STATUSES),
                    )
                    .first()
                )
                if existing is not None:
                    existing.occurrence_count += 1
                    existing.last_seen_at = incident.created_at
                    session.flush()
                    return existing, False

            row = IncidentRow(
                incident_id=incident.incident_id,
                created_at=incident.created_at,
                last_seen_at=incident.created_at,
                route=incident.route,
                anomaly_type=incident.anomaly_type.value,
                severity=incident.severity.value,
                bug_category=incident.bug_category.value,
                status=incident.status.value,
                signature=incident.signature,
                occurrence_count=1,
                evidence=incident.evidence,
            )
            session.add(row)
            session.flush()
            return row, True

    def get_watcher_state(self, path: str) -> Optional[Tuple[int, int]]:
        with session_scope(self.session_factory) as session:
            row = session.get(WatcherStateRow, path)
            return (row.inode, row.offset) if row is not None else None

    def save_watcher_state(self, path: str, inode: int, offset: int) -> None:
        with session_scope(self.session_factory) as session:
            row = session.get(WatcherStateRow, path)
            if row is None:
                session.add(WatcherStateRow(path=path, inode=inode, offset=offset, updated_at=_utc_now_iso()))
            else:
                row.inode, row.offset, row.updated_at = inode, offset, _utc_now_iso()

    def latest_seen_for_signature(self, signature: str) -> Optional[str]:
        """Most recent last_seen_at among ALL incidents (any status) with this signature."""
        if not signature:
            return None
        with session_scope(self.session_factory) as session:
            rows = session.query(IncidentRow.last_seen_at).filter(IncidentRow.signature == signature).all()
            return max((r[0] for r in rows), default=None)

    def save_diagnosis(self, diagnosis: Diagnosis) -> DiagnosisRow:
        with session_scope(self.session_factory) as session:
            existing = session.get(DiagnosisRow, diagnosis.diagnosis_id)
            if existing is not None:
                return existing
            row = DiagnosisRow(
                diagnosis_id=diagnosis.diagnosis_id,
                incident_id=diagnosis.incident_id,
                created_at=diagnosis.created_at,
                root_cause=diagnosis.root_cause,
                confidence=diagnosis.confidence,
                reasoning=diagnosis.reasoning,
                provider_used=diagnosis.provider_used,
                model_name=diagnosis.model_name,
                prompt_version=diagnosis.prompt_version,
                patch_function_name=diagnosis.proposed_patch.function_name if diagnosis.proposed_patch else None,
                patch_source=diagnosis.proposed_patch.corrected_function if diagnosis.proposed_patch else None,
                regression_test=diagnosis.regression_test,
                warnings=diagnosis.warnings,
            )
            session.add(row)
            session.flush()
            return row

    def save_verification(self, report: VerificationReport) -> VerificationRow:
        with session_scope(self.session_factory) as session:
            row = VerificationRow(
                incident_id=report.incident_id,
                diagnosis_id=report.diagnosis_id,
                created_at=_utc_now_iso(),
                status=report.status,
                diff=report.diff,
                report=report.model_dump(),
                duration_s=report.duration_s,
            )
            session.add(row)
            session.flush()
            return row

    def record_review(
        self,
        incident_id: str,
        decision: str,
        reason: Optional[str] = None,
        reviewer: str = "human",
        pr_url: Optional[str] = None,
    ) -> ReviewRow:
        if decision not in {"approved", "rejected", "merged"}:
            raise ValueError(f"Invalid review decision: {decision}")
        clean_reason = reason[:1000] if reason else None
        with session_scope(self.session_factory) as session:
            if session.get(IncidentRow, incident_id) is None:
                raise IncidentNotFound(f"Incident {incident_id} not found")
            row = ReviewRow(
                incident_id=incident_id,
                decision=decision,
                reason=clean_reason,
                reviewer=reviewer,
                pr_url=pr_url,
                decided_at=_utc_now_iso(),
            )
            session.add(row)
            session.flush()
            return row

    def start_run(self, incident_id: str, started_at: Optional[str] = None) -> PipelineRunRow:
        with session_scope(self.session_factory) as session:
            row = PipelineRunRow(
                incident_id=incident_id,
                started_at=started_at or _utc_now_iso(),
            )
            session.add(row)
            session.flush()
            return row

    def update_run(self, run_id: int, **fields: Any) -> None:
        with session_scope(self.session_factory) as session:
            row = session.get(PipelineRunRow, run_id)
            if row is None:
                return
            for k, v in fields.items():
                if hasattr(row, k):
                    setattr(row, k, v)
            session.flush()

    def finish_run(
        self,
        run_id: int,
        outcome: str,
        error: Optional[str] = None,
        finished_at: Optional[str] = None,
    ) -> Optional[PipelineRunRow]:
        with session_scope(self.session_factory) as session:
            row = session.get(PipelineRunRow, run_id)
            if row is None:
                return None
            row.outcome = outcome
            row.error = error
            row.finished_at = finished_at or _utc_now_iso()
            session.flush()
            return row

    def mark_interrupted_runs(self) -> int:
        """Close every run that started but never finished (the process died mid-run)."""
        with session_scope(self.session_factory) as session:
            rows = session.query(PipelineRunRow).filter(PipelineRunRow.finished_at.is_(None)).all()
            now = _utc_now_iso()
            for row in rows:
                row.outcome = "interrupted"
                row.error = "process stopped before the run finished; requeued on restart"
                row.finished_at = now
            return len(rows)

    def list_pending_incidents(self) -> List[IncidentRow]:
        with session_scope(self.session_factory) as session:
            return (
                session.query(IncidentRow)
                .filter(IncidentRow.status == IncidentStatus.PENDING.value)
                .order_by(IncidentRow.created_at)
                .all()
            )

    def resumable_work(self, incident_id: str) -> Tuple[Optional[DiagnosisRow], Optional[VerificationRow]]:
        """Diagnosis (and its verification) saved by an interrupted run of this incident, if any.

        A diagnosis counts only if it is newer than the last run that completed normally, so a
        deliberate rerun (NEEDS_ATTENTION -> PENDING) still gets a fresh diagnosis.
        """
        with session_scope(self.session_factory) as session:
            completed = [
                r.finished_at
                for r in session.query(PipelineRunRow).filter(
                    PipelineRunRow.incident_id == incident_id,
                    PipelineRunRow.finished_at.isnot(None),
                    PipelineRunRow.outcome != "interrupted",
                )
            ]
            diag = (
                session.query(DiagnosisRow)
                .filter(DiagnosisRow.incident_id == incident_id)
                .order_by(desc(DiagnosisRow.created_at))
                .first()
            )
            if diag is None:
                return None, None
            if completed and parse_event_time(diag.created_at) <= max(parse_event_time(c) for c in completed):
                return None, None
            ver = (
                session.query(VerificationRow)
                .filter(VerificationRow.diagnosis_id == diag.diagnosis_id)
                .order_by(desc(VerificationRow.id))
                .first()
            )
            return diag, ver

    @staticmethod
    def _transition(session: Session, incident_id: str, target: str) -> IncidentRow:
        row = session.get(IncidentRow, incident_id)
        if row is None:
            raise IncidentNotFound(f"Incident {incident_id} not found")
        if target not in TRANSITIONS.get(row.status, set()):
            raise InvalidTransition(f"Cannot transition {row.status} -> {target}")
        row.status = target
        return row

    def complete_run(
        self,
        run_id: int,
        incident_id: str,
        new_status: Optional[IncidentStatus | str],
        outcome: str,
        error: Optional[str] = None,
        ready: bool = False,
    ) -> Optional[IncidentRow]:
        """Finish a pipeline run and set the incident's resulting status in ONE transaction.

        A crash can therefore never leave a terminal-looking incident with an unfinished run (or a
        finished run with the incident still PENDING): either both writes land or neither does, and
        startup recovery reprocesses the PENDING incident. `new_status=None` only finishes the run.
        """
        with session_scope(self.session_factory) as session:
            inc = None
            if new_status is not None:
                target = new_status.value if isinstance(new_status, IncidentStatus) else str(new_status)
                inc = self._transition(session, incident_id, target)
                session.flush()
            fault_point("between_status_and_run_finish")
            run = session.get(PipelineRunRow, run_id)
            if run is not None:
                now = _utc_now_iso()
                run.outcome = outcome
                run.error = error
                run.finished_at = now
                if ready:
                    run.ready_at = now
            session.flush()
            return inc

    def update_watch_and_status(
        self, incident_id: str, new_status: Optional[IncidentStatus | str], **watch_fields: Any
    ) -> Optional[WatchRow]:
        """Update a monitor watch and (if the transition is allowed) the incident status atomically."""
        with session_scope(self.session_factory) as session:
            watch = session.get(WatchRow, incident_id)
            if watch is None:
                return None
            for k, v in watch_fields.items():
                if hasattr(watch, k):
                    setattr(watch, k, v)
            session.flush()
            fault_point("between_watch_and_status")
            if new_status is not None:
                target = new_status.value if isinstance(new_status, IncidentStatus) else str(new_status)
                inc = session.get(IncidentRow, incident_id)
                # Same semantics as before: a disallowed transition is skipped, the watch still updates.
                if inc is not None and target in TRANSITIONS.get(inc.status, set()):
                    inc.status = target
            session.flush()
            return watch

    def set_status(self, incident_id: str, new_status: IncidentStatus | str) -> IncidentRow:
        target = new_status.value if isinstance(new_status, IncidentStatus) else str(new_status)
        with session_scope(self.session_factory) as session:
            row = session.get(IncidentRow, incident_id)
            if row is None:
                raise IncidentNotFound(f"Incident {incident_id} not found")
            allowed = TRANSITIONS.get(row.status, set())
            if target not in allowed:
                raise InvalidTransition(f"Cannot transition {row.status} -> {target}")
            row.status = target
            session.flush()
            return row

    def list_incidents(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[IncidentRow]:
        with session_scope(self.session_factory) as session:
            q = session.query(IncidentRow)
            if status:
                q = q.filter(IncidentRow.status == status)
            return (
                q.order_by(desc(IncidentRow.created_at))
                .offset(offset)
                .limit(limit)
                .all()
            )

    def get_incident_bundle(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with session_scope(self.session_factory) as session:
            inc = session.get(IncidentRow, incident_id)
            if inc is None:
                return None
            diag = (
                session.query(DiagnosisRow)
                .filter(DiagnosisRow.incident_id == incident_id)
                .order_by(desc(DiagnosisRow.created_at))
                .first()
            )
            ver = (
                session.query(VerificationRow)
                .filter(VerificationRow.incident_id == incident_id)
                .order_by(desc(VerificationRow.id))
                .first()
            )
            reviews = (
                session.query(ReviewRow)
                .filter(ReviewRow.incident_id == incident_id)
                .order_by(desc(ReviewRow.id))
                .all()
            )
            watch = session.get(WatchRow, incident_id)
            return {
                "incident": inc,
                "diagnosis": diag,
                "verification": ver,
                "reviews": reviews,
                "watch": watch,
            }

    def upsert_watch(
        self,
        incident_id: str,
        signature: str,
        route: str,
        anomaly_type: str,
        started_at: str,
        deadline: str,
        state: str = "watching",
    ) -> WatchRow:
        with session_scope(self.session_factory) as session:
            existing = session.get(WatchRow, incident_id)
            if existing is not None:
                existing.started_at = started_at
                existing.deadline = deadline
                existing.state = state
                existing.successes_since = 0
                existing.recurrences = 0
                session.flush()
                return existing
            row = WatchRow(
                incident_id=incident_id,
                signature=signature,
                route=route,
                anomaly_type=anomaly_type,
                started_at=started_at,
                last_scan_at=started_at,
                deadline=deadline,
                state=state,
            )
            session.add(row)
            session.flush()
            return row

    def list_active_watches(self) -> List[WatchRow]:
        with session_scope(self.session_factory) as session:
            return (
                session.query(WatchRow)
                .filter(WatchRow.state.in_(["watching", "inconclusive"]))
                .all()
            )

    def get_watch(self, incident_id: str) -> Optional[WatchRow]:
        with session_scope(self.session_factory) as session:
            return session.get(WatchRow, incident_id)

    def update_watch(self, incident_id: str, **fields: Any) -> Optional[WatchRow]:
        with session_scope(self.session_factory) as session:
            row = session.get(WatchRow, incident_id)
            if row is None:
                return None
            for k, v in fields.items():
                if hasattr(row, k):
                    setattr(row, k, v)
            session.flush()
            return row

    def stats(self) -> Dict[str, Any]:
        with session_scope(self.session_factory) as session:
            status_rows = (
                session.query(IncidentRow.status, func.count(IncidentRow.incident_id))
                .group_by(IncidentRow.status)
                .all()
            )
            counts_by_status = {status: count for status, count in status_rows}

            total_ver = session.query(func.count(VerificationRow.id)).scalar() or 0
            verified_ver = (
                session.query(func.count(VerificationRow.id))
                .filter(VerificationRow.status == "verified")
                .scalar()
                or 0
            )
            verified_rate = (verified_ver / total_ver) if total_ver else 0.0

            total_reviews = session.query(func.count(ReviewRow.id)).scalar() or 0
            approved_reviews = (
                session.query(func.count(ReviewRow.id))
                .filter(ReviewRow.decision.in_(["approved", "merged"]))
                .scalar()
                or 0
            )
            approval_rate = (approved_reviews / total_reviews) if total_reviews else 0.0

            run_rows = (
                session.query(PipelineRunRow.ready_at, IncidentRow.created_at)
                .join(IncidentRow, PipelineRunRow.incident_id == IncidentRow.incident_id)
                .filter(PipelineRunRow.ready_at.isnot(None))
                .all()
            )
            latencies: List[float] = []
            for ready_at, created_at in run_rows:
                try:
                    dt = (parse_event_time(ready_at) - parse_event_time(created_at)).total_seconds()
                    latencies.append(max(0.0, dt))
                except Exception:
                    continue
            latencies.sort()

            total_llm_diagnosed = (
                session.query(func.count(DiagnosisRow.diagnosis_id))
                .filter(DiagnosisRow.provider_used != "none")
                .scalar()
                or 0
            )

            return {
                "counts_by_status": counts_by_status,
                "verified_rate": verified_rate,
                "approval_rate": approval_rate,
                "ready_latency_median_s": _percentile(latencies, 0.50),
                "ready_latency_p90_s": _percentile(latencies, 0.90),
                "total_llm_diagnosed": total_llm_diagnosed,
            }

    def count_recent_incidents(self, since_iso: str) -> int:
        with session_scope(self.session_factory) as session:
            return (
                session.query(func.count(IncidentRow.incident_id))
                .filter(IncidentRow.created_at >= since_iso)
                .scalar()
                or 0
            )

    def count_recent_llm_calls(self, since_iso: str) -> int:
        with session_scope(self.session_factory) as session:
            return (
                session.query(func.count(DiagnosisRow.diagnosis_id))
                .filter(
                    DiagnosisRow.created_at >= since_iso,
                    DiagnosisRow.provider_used != "none",
                )
                .scalar()
                or 0
            )

    def similar_cases(self, incident: Incident, limit: int = 3) -> List[dict]:
        """Return human-reviewed similar cases prioritized by signature, category+route, category."""
        with session_scope(self.session_factory) as session:
            reviewed_rows = (
                session.query(IncidentRow, ReviewRow)
                .join(ReviewRow, IncidentRow.incident_id == ReviewRow.incident_id)
                .filter(IncidentRow.incident_id != incident.incident_id)
                .order_by(desc(ReviewRow.id))
                .all()
            )

            # Keep latest review per incident.
            latest_by_inc: Dict[str, Tuple[IncidentRow, ReviewRow]] = {}
            for inc_row, rev_row in reviewed_rows:
                if inc_row.incident_id not in latest_by_inc:
                    latest_by_inc[inc_row.incident_id] = (inc_row, rev_row)

            tiers: List[List[Tuple[IncidentRow, ReviewRow]]] = [[], [], []]
            for inc_row, rev_row in latest_by_inc.values():
                if incident.signature and inc_row.signature == incident.signature:
                    tiers[0].append((inc_row, rev_row))
                elif (
                    inc_row.bug_category == incident.bug_category.value
                    and inc_row.route == incident.route
                ):
                    tiers[1].append((inc_row, rev_row))
                elif inc_row.bug_category == incident.bug_category.value:
                    tiers[2].append((inc_row, rev_row))

            results: List[dict] = []
            for tier in tiers:
                # Put rejected cases first within each tier (most informative).
                tier.sort(
                    key=lambda pair: (0 if pair[1].decision == "rejected" else 1, pair[1].decided_at),
                )
                # Keep newest first among same decision.
                rejected = [p for p in tier if p[1].decision == "rejected"]
                accepted = [p for p in tier if p[1].decision != "rejected"]
                rejected.sort(key=lambda p: p[1].decided_at, reverse=True)
                accepted.sort(key=lambda p: p[1].decided_at, reverse=True)

                for inc_row, rev_row in rejected + accepted:
                    if len(results) >= limit:
                        return results
                    diag = (
                        session.query(DiagnosisRow)
                        .filter(DiagnosisRow.incident_id == inc_row.incident_id)
                        .order_by(desc(DiagnosisRow.created_at))
                        .first()
                    )
                    ver = (
                        session.query(VerificationRow)
                        .filter(VerificationRow.incident_id == inc_row.incident_id)
                        .order_by(desc(VerificationRow.id))
                        .first()
                    )
                    outcome = "rejected" if rev_row.decision == "rejected" else "accepted"
                    reason = (rev_row.reason or "")[:500] if rev_row.reason else None
                    results.append(
                        {
                            "root_cause": (diag.root_cause[:500] if diag else ""),
                            "patch_summary": _build_patch_summary(diag, ver),
                            "outcome": outcome,
                            "reason": reason,
                            "rejection_reason": reason if outcome == "rejected" else None,
                            "created_at": inc_row.created_at,
                        }
                    )
            return results


class RepositoryHistoryProvider:
    """HistoryProvider adapter backed by KnowledgeRepository."""

    def __init__(self, repo: KnowledgeRepository) -> None:
        self.repo = repo

    def similar_cases(self, incident: Incident, limit: int = 3) -> List[dict]:
        return self.repo.similar_cases(incident, limit=limit)
