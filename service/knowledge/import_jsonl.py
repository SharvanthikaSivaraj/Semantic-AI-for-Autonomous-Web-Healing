import argparse
from pathlib import Path
from typing import Dict, List, Optional

from service.detection.incident import Incident, IncidentStatus
from service.diagnosis.schema import Diagnosis
from service.knowledge.database import create_db_engine, create_session_factory, init_db, session_scope
from service.knowledge.models import DiagnosisRow, IncidentRow, VerificationRow
from service.knowledge.repository import KnowledgeRepository, _utc_now_iso
from service.resolution.schema import VerificationReport


def _load_jsonl(path: Path, model_cls):
    items = []
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(model_cls.model_validate_json(line))
        except Exception:
            continue
    return items


def import_jsonl_files(
    repo: KnowledgeRepository,
    incidents_path: Optional[Path] = None,
    diagnoses_path: Optional[Path] = None,
    verifications_path: Optional[Path] = None,
) -> Dict[str, int]:
    """Idempotently import JSONL artifacts into the Knowledge Store and return inserted counts."""
    counts = {"incidents": 0, "diagnoses": 0, "verifications": 0}

    incidents: List[Incident] = _load_jsonl(incidents_path, Incident) if incidents_path else []
    diagnoses: List[Diagnosis] = _load_jsonl(diagnoses_path, Diagnosis) if diagnoses_path else []
    verifications: List[VerificationReport] = (
        _load_jsonl(verifications_path, VerificationReport) if verifications_path else []
    )

    with session_scope(repo.session_factory) as session:
        for inc in incidents:
            if session.get(IncidentRow, inc.incident_id) is None:
                session.add(
                    IncidentRow(
                        incident_id=inc.incident_id,
                        created_at=inc.created_at,
                        last_seen_at=inc.created_at,
                        route=inc.route,
                        anomaly_type=inc.anomaly_type.value,
                        severity=inc.severity.value,
                        bug_category=inc.bug_category.value,
                        status=inc.status.value,
                        signature=inc.signature,
                        occurrence_count=1,
                        evidence=inc.evidence,
                    )
                )
                counts["incidents"] += 1
        session.flush()

        for diag in diagnoses:
            if session.get(IncidentRow, diag.incident_id) is None:
                continue
            if session.get(DiagnosisRow, diag.diagnosis_id) is None:
                session.add(
                    DiagnosisRow(
                        diagnosis_id=diag.diagnosis_id,
                        incident_id=diag.incident_id,
                        created_at=diag.created_at,
                        root_cause=diag.root_cause,
                        confidence=diag.confidence,
                        reasoning=diag.reasoning,
                        provider_used=diag.provider_used,
                        model_name=diag.model_name,
                        prompt_version=diag.prompt_version,
                        patch_function_name=diag.proposed_patch.function_name if diag.proposed_patch else None,
                        patch_source=diag.proposed_patch.corrected_function if diag.proposed_patch else None,
                        regression_test=diag.regression_test,
                        warnings=diag.warnings,
                    )
                )
                counts["diagnoses"] += 1
        session.flush()

        for ver in verifications:
            if session.get(IncidentRow, ver.incident_id) is None:
                continue
            if session.get(DiagnosisRow, ver.diagnosis_id) is None:
                continue
            exists = (
                session.query(VerificationRow)
                .filter(
                    VerificationRow.incident_id == ver.incident_id,
                    VerificationRow.diagnosis_id == ver.diagnosis_id,
                )
                .first()
            )
            if exists is None:
                session.add(
                    VerificationRow(
                        incident_id=ver.incident_id,
                        diagnosis_id=ver.diagnosis_id,
                        created_at=_utc_now_iso(),
                        status=ver.status,
                        diff=ver.diff,
                        report=ver.model_dump(),
                        duration_s=ver.duration_s,
                    )
                )
                counts["verifications"] += 1

            # Set incident status from verification status per Section 5 policy.
            inc_row = session.get(IncidentRow, ver.incident_id)
            if inc_row is not None and inc_row.status == IncidentStatus.PENDING.value:
                inc_row.status = (
                    IncidentStatus.PENDING_APPROVAL.value
                    if ver.status == "verified"
                    else IncidentStatus.NEEDS_ATTENTION.value
                )

    return counts


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Import JSONL outputs into Knowledge Store.")
    parser.add_argument("--incidents", default="incidents.jsonl")
    parser.add_argument("--diagnoses", default="diagnoses.jsonl")
    parser.add_argument("--verifications", default="verifications.jsonl")
    parser.add_argument("--db", default=None)
    args = parser.parse_args(argv)

    engine = create_db_engine(args.db)
    init_db(engine)
    repo = KnowledgeRepository(create_session_factory(engine))

    counts = import_jsonl_files(
        repo,
        incidents_path=Path(args.incidents),
        diagnoses_path=Path(args.diagnoses),
        verifications_path=Path(args.verifications),
    )
    print(
        f"Imported: {counts['incidents']} incidents, "
        f"{counts['diagnoses']} diagnoses, "
        f"{counts['verifications']} verifications"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
