from pydantic import BaseModel, Field
from typing import List
from enum import Enum
import uuid

from agent.schema import utc_timestamp

class AnomalyType(str, Enum):
    LATENCY_SPIKE = "LATENCY_SPIKE"
    HIGH_ERROR_RATE = "HIGH_ERROR_RATE"
    NEW_EXCEPTION = "NEW_EXCEPTION"
    STATIC_SCAN = "STATIC_SCAN"

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

class BugCategory(str, Enum):
    VALIDATION = "validation"
    NULL_HANDLING = "null_handling"
    OFF_BY_ONE = "off_by_one"
    TIMEOUT = "timeout"
    UNKNOWN = "unknown"

class IncidentStatus(str, Enum):
    # PENDING: newly detected, awaiting diagnosis/verification.
    # PENDING_APPROVAL: verified patch ready for human review.
    # NEEDS_ATTENTION: no usable/verified patch or budget exceeded; requires human inspection.
    # APPROVED: a human says they accepted/applied this fix.
    # REJECTED: human rejected the proposed fix.
    # RESOLVED: fix verified in production (no recurrence) or merged/closed.
    # FIX_FAILED: post-apply monitoring detected recurrence of the same bug.
    # FAILED: pipeline or terminal failure.
    PENDING = "PENDING"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    NEEDS_ATTENTION = "NEEDS_ATTENTION"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    RESOLVED = "RESOLVED"
    FIX_FAILED = "FIX_FAILED"
    FAILED = "FAILED"

class Incident(BaseModel):
    incident_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = Field(default_factory=utc_timestamp)  # naive-UTC format, see agent.schema
    route: str
    anomaly_type: AnomalyType
    severity: Severity
    bug_category: BugCategory = BugCategory.UNKNOWN
    status: IncidentStatus = IncidentStatus.PENDING
    signature: str = ""
    evidence: List[dict] = []
