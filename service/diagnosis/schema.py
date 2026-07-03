from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
import uuid

class ProposedPatch(BaseModel):
    function_name: str
    corrected_function: str

class Diagnosis(BaseModel):
    diagnosis_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    root_cause: str
    confidence: float
    proposed_patch: Optional[ProposedPatch] = None
    reasoning: str
    provider_used: str  # "gemini" | "groq" | "none"
