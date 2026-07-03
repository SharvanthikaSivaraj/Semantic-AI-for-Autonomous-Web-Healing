from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
import uuid

class AppEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    route: str
    method: str
    status_code: int
    latency_ms: float
    exception_type: Optional[str] = None
    exception_message: Optional[str] = None
    stack_trace: Optional[str] = None
