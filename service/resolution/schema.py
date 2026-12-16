from typing import List, Literal, Optional
from pydantic import BaseModel, Field

VerificationStatus = Literal[
    "verified",
    "unverified",
    "failed",
    "rejected",
    "stale",
    "error",
]


IsolationLevel = Literal["container", "process-only"]


class TestSummary(BaseModel):
    __test__ = False  # not a pytest test class (the name starts with "Test"); no effect on the schema
    passed: int = 0
    failed: int = 0
    errors: int = 0
    failed_ids: List[str] = Field(default_factory=list)
    passed_ids: List[str] = Field(default_factory=list)
    duration_s: float = 0.0
    timed_out: bool = False
    # Validity evidence: a run that executed nothing must never count as a passing baseline.
    collection_errors: int = 0
    crashed: bool = False
    exit_code: Optional[int] = None
    output_tail: str = ""

    @property
    def executed(self) -> int:
        """Tests that actually ran (collection-error entries are not tests)."""
        return self.passed + self.failed + max(0, self.errors - self.collection_errors)


class Check(BaseModel):
    name: str
    ok: bool
    detail: str = ""


class VerificationReport(BaseModel):
    incident_id: str
    diagnosis_id: str
    status: VerificationStatus
    checks: List[Check] = Field(default_factory=list)
    diff: str = ""
    pre_tests: Optional[TestSummary] = None
    post_tests: Optional[TestSummary] = None
    regression_test_valid: Optional[bool] = None
    regression_red_to_green: bool = False
    regression_test_source: Optional[str] = None
    fixed_existing_tests: List[str] = Field(default_factory=list)
    new_failures: List[str] = Field(default_factory=list)
    branch_name: Optional[str] = None
    duration_s: float = 0.0
    isolation: Optional[IsolationLevel] = None
    warnings: List[str] = Field(default_factory=list)
