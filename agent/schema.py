from datetime import datetime, timezone
from typing import Any, Optional
import uuid

from pydantic import BaseModel, Field


def utc_timestamp() -> str:
    """Current UTC time in the project's stored timestamp format.

    Format (deliberately unchanged from the old `datetime.utcnow().isoformat()`): naive ISO-8601 in
    UTC with no offset, e.g. "2026-12-16T09:08:18.816922" (microseconds omitted when zero). Every
    event, incident and diagnosis already on disk uses it, and readers treat a missing offset as UTC
    (service.detection.baseline.parse_event_time). The clock is timezone-aware; only the offset is
    dropped when serializing, so new rows compare and sort exactly like old ones.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


class AppEvent(BaseModel):
    """Structured telemetry event captured for a single HTTP request."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(default_factory=utc_timestamp)
    route: str
    method: str
    status_code: int
    latency_ms: float
    exception_type: Optional[str] = None
    exception_message: Optional[str] = None
    stack_trace: Optional[str] = None
    # Sanitized request snapshot: query_keys, path_params, content_length, user_agent, has_auth_header.
    request_meta: dict[str, Any] = Field(default_factory=dict)
