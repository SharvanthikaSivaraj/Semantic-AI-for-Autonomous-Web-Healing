from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime
from enum import Enum
import uuid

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
    PENDING = "PENDING"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    RESOLVED = "RESOLVED"
    FAILED = "FAILED"

class Incident(BaseModel):
    incident_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    route: str
    anomaly_type: AnomalyType
    severity: Severity
    bug_category: BugCategory = BugCategory.UNKNOWN
    status: IncidentStatus = IncidentStatus.PENDING
    evidence: List[dict] = []
