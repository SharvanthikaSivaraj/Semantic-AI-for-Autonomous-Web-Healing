from pathlib import Path

import pytest

from service.detection.incident import AnomalyType, BugCategory, Incident, IncidentStatus, Severity
from service.diagnosis.schema import Diagnosis, ProposedPatch
from service.knowledge.database import create_db_engine, create_session_factory, init_db
from service.knowledge.import_jsonl import import_jsonl_files
from service.knowledge.repository import InvalidTransition, KnowledgeRepository
from service.resolution.schema import VerificationReport


def _make_repo(tmp_path: Path) -> KnowledgeRepository:
    engine = create_db_engine(tmp_path / "test_knowledge.db")
    init_db(engine)
    return KnowledgeRepository(create_session_factory(engine))


def _incident(sig: str = "/orders|AttributeError|main.py:44", route: str = "/orders", cat: BugCategory = BugCategory.NULL_HANDLING) -> Incident:
    return Incident(
        route=route,
        anomaly_type=AnomalyType.NEW_EXCEPTION,
        severity=Severity.HIGH,
        bug_category=cat,
        signature=sig,
        evidence=[{"route": route}],
    )


def test_upsert_dedupe_and_reopen_after_rejected(tmp_path: Path):
    repo = _make_repo(tmp_path)
    inc1 = _incident()
    row1, created1 = repo.upsert_incident(inc1)
    assert created1 is True
    assert row1.occurrence_count == 1

    # Same signature while OPEN -> increments occurrence_count, created=False.
    inc2 = _incident()
    row2, created2 = repo.upsert_incident(inc2)
    assert created2 is False
    assert row2.incident_id == row1.incident_id
    assert row2.occurrence_count == 2

    # Transition to REJECTED (closed).
    repo.set_status(row1.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.set_status(row1.incident_id, IncidentStatus.REJECTED)

    # New incident with same signature creates a new row.
    inc3 = _incident()
    row3, created3 = repo.upsert_incident(inc3)
    assert created3 is True
    assert row3.incident_id != row1.incident_id


def test_status_transitions(tmp_path: Path):
    repo = _make_repo(tmp_path)
    inc = _incident()
    repo.upsert_incident(inc)

    repo.set_status(inc.incident_id, IncidentStatus.NEEDS_ATTENTION)
    repo.set_status(inc.incident_id, IncidentStatus.PENDING)
    repo.set_status(inc.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.set_status(inc.incident_id, IncidentStatus.APPROVED)
    repo.set_status(inc.incident_id, IncidentStatus.RESOLVED)

    # Terminal state cannot transition.
    with pytest.raises(InvalidTransition):
        repo.set_status(inc.incident_id, IncidentStatus.PENDING)

    # Invalid jump from PENDING -> RESOLVED.
    inc2 = _incident(sig="/other|sig")
    repo.upsert_incident(inc2)
    with pytest.raises(InvalidTransition):
        repo.set_status(inc2.incident_id, IncidentStatus.RESOLVED)


def test_similar_cases_priority_rejected_first_and_limit(tmp_path: Path):
    repo = _make_repo(tmp_path)

    # 1. Same signature, approved
    i_sig_acc = _incident(sig="sig-A", route="/orders", cat=BugCategory.NULL_HANDLING)
    repo.upsert_incident(i_sig_acc)
    repo.save_diagnosis(Diagnosis(incident_id=i_sig_acc.incident_id, root_cause="rc sig accepted", confidence=0.9, reasoning="r", provider_used="fake"))
    repo.set_status(i_sig_acc.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.record_review(i_sig_acc.incident_id, "approved", reason="looks good")
    repo.set_status(i_sig_acc.incident_id, IncidentStatus.APPROVED)

    # 2. Same signature, rejected (must appear BEFORE same-signature approved!)
    i_sig_rej = _incident(sig="sig-A", route="/orders", cat=BugCategory.NULL_HANDLING)
    repo.upsert_incident(i_sig_rej)
    repo.save_diagnosis(Diagnosis(incident_id=i_sig_rej.incident_id, root_cause="rc sig rejected", confidence=0.8, reasoning="r", provider_used="fake"))
    repo.set_status(i_sig_rej.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.record_review(i_sig_rej.incident_id, "rejected", reason="breaks checkout")
    repo.set_status(i_sig_rej.incident_id, IncidentStatus.REJECTED)

    # 3. Same category only, rejected
    i_cat_rej = _incident(sig="sig-B", route="/other", cat=BugCategory.NULL_HANDLING)
    repo.upsert_incident(i_cat_rej)
    repo.save_diagnosis(Diagnosis(incident_id=i_cat_rej.incident_id, root_cause="rc cat rejected", confidence=0.7, reasoning="r", provider_used="fake"))
    repo.set_status(i_cat_rej.incident_id, IncidentStatus.PENDING_APPROVAL)
    repo.record_review(i_cat_rej.incident_id, "rejected", reason="incomplete")
    repo.set_status(i_cat_rej.incident_id, IncidentStatus.REJECTED)

    # 4. Unreviewed incident with same signature -> must NOT appear.
    i_unrev = _incident(sig="sig-A", route="/orders", cat=BugCategory.NULL_HANDLING)
    repo.upsert_incident(i_unrev)

    query = _incident(sig="sig-A", route="/orders", cat=BugCategory.NULL_HANDLING)
    cases = repo.similar_cases(query, limit=2)
    assert len(cases) == 2
    assert cases[0]["root_cause"] == "rc sig rejected"
    assert cases[0]["outcome"] == "rejected"
    assert cases[1]["root_cause"] == "rc sig accepted"
    assert cases[1]["outcome"] == "accepted"

    # Querying by its own ID excludes itself.
    self_cases = repo.similar_cases(i_sig_rej, limit=5)
    assert all(c["root_cause"] != "rc sig rejected" for c in self_cases)


def test_import_jsonl_idempotent(tmp_path: Path):
    repo = _make_repo(tmp_path)
    inc = _incident()
    diag = Diagnosis(
        incident_id=inc.incident_id,
        root_cause="null check missing",
        confidence=0.9,
        proposed_patch=ProposedPatch(function_name="f", corrected_function="def f():\n    pass"),
        reasoning="r",
        provider_used="fake",
    )
    ver = VerificationReport(
        incident_id=inc.incident_id,
        diagnosis_id=diag.diagnosis_id,
        status="verified",
        diff="--- a/x.py\n+++ b/x.py\n",
    )

    inc_p = tmp_path / "incidents.jsonl"
    diag_p = tmp_path / "diagnoses.jsonl"
    ver_p = tmp_path / "verifications.jsonl"
    inc_p.write_text(inc.model_dump_json() + "\n", encoding="utf-8")
    diag_p.write_text(diag.model_dump_json() + "\n", encoding="utf-8")
    ver_p.write_text(ver.model_dump_json() + "\n", encoding="utf-8")

    c1 = import_jsonl_files(repo, inc_p, diag_p, ver_p)
    assert c1 == {"incidents": 1, "diagnoses": 1, "verifications": 1}

    bundle = repo.get_incident_bundle(inc.incident_id)
    assert bundle is not None
    assert bundle["incident"].status == IncidentStatus.PENDING_APPROVAL.value

    # Second import inserts 0 rows.
    c2 = import_jsonl_files(repo, inc_p, diag_p, ver_p)
    assert c2 == {"incidents": 0, "diagnoses": 0, "verifications": 0}
