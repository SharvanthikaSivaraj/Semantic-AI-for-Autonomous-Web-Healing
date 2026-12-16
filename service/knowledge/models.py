from sqlalchemy import JSON, Column, Float, ForeignKey, Integer, String, Text

from service.knowledge.database import Base


class IncidentRow(Base):
    __tablename__ = "incidents"

    incident_id = Column(String, primary_key=True)
    created_at = Column(String, nullable=False)
    last_seen_at = Column(String, nullable=False)
    route = Column(String, nullable=False)
    anomaly_type = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    bug_category = Column(String, nullable=False)
    status = Column(String, nullable=False, index=True)
    signature = Column(String, nullable=False, index=True)
    occurrence_count = Column(Integer, nullable=False, default=1)
    evidence = Column(JSON, nullable=False, default=list)


class DiagnosisRow(Base):
    __tablename__ = "diagnoses"

    diagnosis_id = Column(String, primary_key=True)
    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(String, nullable=False)
    root_cause = Column(Text, nullable=False)
    confidence = Column(Float, nullable=False)
    reasoning = Column(Text, nullable=False)
    provider_used = Column(String, nullable=False)
    model_name = Column(String, nullable=True)
    prompt_version = Column(String, nullable=False, default="v1")
    patch_function_name = Column(String, nullable=True)
    patch_source = Column(Text, nullable=True)
    regression_test = Column(Text, nullable=True)
    warnings = Column(JSON, nullable=False, default=list)


class VerificationRow(Base):
    __tablename__ = "verifications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    diagnosis_id = Column(String, ForeignKey("diagnoses.diagnosis_id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(String, nullable=False)
    status = Column(String, nullable=False)
    diff = Column(Text, nullable=False, default="")
    report = Column(JSON, nullable=False)
    duration_s = Column(Float, nullable=False, default=0.0)


class ReviewRow(Base):
    __tablename__ = "reviews"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    decision = Column(String, nullable=False)  # approved | rejected | merged
    reason = Column(Text, nullable=True)
    reviewer = Column(String, nullable=False, default="human")
    pr_url = Column(String, nullable=True)
    decided_at = Column(String, nullable=False)


class PipelineRunRow(Base):
    __tablename__ = "pipeline_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"), nullable=False, index=True)
    started_at = Column(String, nullable=False)
    diagnosed_at = Column(String, nullable=True)
    verified_at = Column(String, nullable=True)
    ready_at = Column(String, nullable=True)
    finished_at = Column(String, nullable=True)
    outcome = Column(String, nullable=True)
    error = Column(Text, nullable=True)


class WatchRow(Base):
    __tablename__ = "watches"

    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"), primary_key=True)
    signature = Column(String, nullable=False, index=True)
    route = Column(String, nullable=False, index=True)
    anomaly_type = Column(String, nullable=False, default="NEW_EXCEPTION")
    started_at = Column(String, nullable=False)
    last_event_at = Column(String, nullable=True)
    last_scan_at = Column(String, nullable=True)
    successes_since = Column(Integer, nullable=False, default=0)
    recurrences = Column(Integer, nullable=False, default=0)
    deadline = Column(String, nullable=False)
    state = Column(String, nullable=False, default="watching")  # watching|inconclusive|resolved|failed|timed_out


class WatcherStateRow(Base):
    """Persisted tail position of the event log so a restart resumes instead of replaying."""

    __tablename__ = "watcher_state"

    path = Column(String, primary_key=True)
    inode = Column(Integer, nullable=False)
    offset = Column(Integer, nullable=False)
    updated_at = Column(String, nullable=False)
