from typing import Optional
import uuid

from pydantic import BaseModel, Field

from agent.schema import utc_timestamp


class ProposedPatch(BaseModel):
    function_name: str
    corrected_function: str


class Diagnosis(BaseModel):
    diagnosis_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str
    created_at: str = Field(default_factory=utc_timestamp)  # naive-UTC format, see agent.schema
    root_cause: str
    confidence: float
    proposed_patch: Optional[ProposedPatch] = None
    reasoning: str
    provider_used: str  # "gemini" | "groq" | "none"
    regression_test: Optional[str] = None
    model_name: Optional[str] = None
    prompt_version: str = "v1"
    warnings: list[str] = Field(default_factory=list)
