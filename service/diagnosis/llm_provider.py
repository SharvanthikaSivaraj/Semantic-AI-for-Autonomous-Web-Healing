from abc import ABC, abstractmethod
import ast
import json
from pathlib import Path
import threading
import time
from typing import Any, List, Optional, Sequence, Union

from pydantic import BaseModel, ValidationError

from service.detection.incident import Incident
from service.diagnosis.code_locator import CodeContext, locate
from service.diagnosis.context_builder import (
    PROMPT_VERSION,
    HistoryProvider,
    NullHistoryProvider,
    build_prompt,
)
from service.diagnosis.schema import Diagnosis, ProposedPatch

_MAX_TEXT_LEN = 1500


class _LLMDiagnosisPayload(BaseModel):
    root_cause: str
    reasoning: str
    confidence: float
    proposed_patch: Optional[ProposedPatch] = None
    regression_test: Optional[str] = None


class DiagnosisProvider(ABC):
    """Abstract interface for LLM diagnosis backends."""

    name: str = "base"
    model_name: Optional[str] = None

    def is_available(self) -> bool:
        return True

    @abstractmethod
    def generate(self, prompt: str, timeout: float = 30.0) -> str:
        """Send prompt to the LLM and return raw JSON text."""


class FakeProvider(DiagnosisProvider):
    """Deterministic in-memory provider for unit tests."""

    def __init__(
        self,
        responses: Sequence[Union[str, Exception]],
        name: str = "fake",
        model_name: str = "fake-model",
        available: bool = True,
    ) -> None:
        self.name = name
        self.model_name = model_name
        self._available = available
        self._responses = list(responses)
        self.prompts: List[str] = []

    def is_available(self) -> bool:
        return self._available

    def generate(self, prompt: str, timeout: float = 30.0) -> str:
        self.prompts.append(prompt)
        if not self._responses:
            raise RuntimeError("FakeProvider has no remaining scripted responses")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _strip_json_fences(raw: str) -> str:
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def _contains_function(source: str, expected_name: Optional[str] = None, prefix: Optional[str] = None) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if expected_name is not None and node.name == expected_name:
                return True
            if prefix is not None and node.name.startswith(prefix):
                return True
    return False


def _build_repair_prompt(original_prompt: str, bad_output: str, error: str) -> str:
    return (
        f"{original_prompt}\n\n"
        "Your previous response was invalid JSON or did not match the required schema.\n"
        f"Error: {error}\n"
        f"Previous output:\n{bad_output[:800]}\n\n"
        "Return ONLY valid JSON matching the exact schema."
    )


class DiagnosisService:
    """Orchestrates code location, prompt building, LLM fallback, and output validation."""

    def __init__(
        self,
        providers: Sequence[DiagnosisProvider],
        history_provider: Optional[HistoryProvider] = None,
        project_root: Optional[Path | str] = None,
        timeout: float = 30.0,
        max_attempts: int = 2,
        backoff_base: float = 0.5,
    ) -> None:
        self.providers = list(providers)
        self.history_provider: HistoryProvider = history_provider or NullHistoryProvider()
        self.project_root = project_root
        self.timeout = timeout
        self.max_attempts = max(1, max_attempts)
        self.backoff_base = backoff_base

    def _call_with_timeout(self, provider: DiagnosisProvider, prompt: str) -> str:
        """Hard wall-clock deadline: the call runs in a daemon thread that is abandoned on timeout.

        (A ThreadPoolExecutor `with` block would wait for the hung call, defeating the deadline.)
        Providers additionally receive the timeout so SDK-level timeouts can free the thread.
        """
        outcome: dict = {}
        done = threading.Event()

        def _target() -> None:
            try:
                outcome["value"] = provider.generate(prompt, self.timeout)
            except BaseException as exc:  # noqa: BLE001 - re-raised in the caller's thread
                outcome["error"] = exc
            finally:
                done.set()

        threading.Thread(target=_target, name=f"llm-{provider.name}", daemon=True).start()
        if not done.wait(self.timeout):
            raise TimeoutError(f"{provider.name} timed out after {self.timeout}s")
        if "error" in outcome:
            raise outcome["error"]
        return outcome["value"]

    def _generate_with_retries(self, provider: DiagnosisProvider, prompt: str) -> str:
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_attempts):
            try:
                return self._call_with_timeout(provider, prompt)
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < self.max_attempts:
                    time.sleep(self.backoff_base * (2 ** attempt))
        assert last_exc is not None
        raise last_exc

    def _parse_payload(self, raw_text: str) -> _LLMDiagnosisPayload:
        cleaned = _strip_json_fences(raw_text)
        data: Any = json.loads(cleaned)
        return _LLMDiagnosisPayload.model_validate(data)

    def _validate_and_build(
        self,
        incident: Incident,
        payload: _LLMDiagnosisPayload,
        code_context: Optional[CodeContext],
        provider: DiagnosisProvider,
        warnings: List[str],
    ) -> Diagnosis:
        confidence = max(0.0, min(1.0, float(payload.confidence)))
        root_cause = payload.root_cause[:_MAX_TEXT_LEN]
        reasoning = payload.reasoning[:_MAX_TEXT_LEN]
        proposed_patch = payload.proposed_patch
        regression_test = payload.regression_test

        if proposed_patch is not None:
            if code_context is None:
                warnings.append("Dropped proposed_patch: no CodeContext located.")
                proposed_patch = None
                confidence *= 0.3
            elif proposed_patch.function_name != code_context.function_name:
                warnings.append(
                    f"Dropped proposed_patch: function_name '{proposed_patch.function_name}' "
                    f"!= '{code_context.function_name}'."
                )
                proposed_patch = None
                confidence *= 0.3
            elif not _contains_function(
                proposed_patch.corrected_function,
                expected_name=code_context.function_name,
            ):
                warnings.append(
                    f"Dropped proposed_patch: corrected_function failed AST validation "
                    f"for '{code_context.function_name}'."
                )
                proposed_patch = None
                confidence *= 0.3

        if regression_test is not None:
            if not _contains_function(regression_test, prefix="test_"):
                warnings.append("Dropped regression_test: failed AST validation for 'test_*'.")
                regression_test = None

        return Diagnosis(
            incident_id=incident.incident_id,
            root_cause=root_cause,
            confidence=confidence,
            proposed_patch=proposed_patch,
            reasoning=reasoning,
            provider_used=provider.name,
            regression_test=regression_test,
            model_name=provider.model_name,
            prompt_version=PROMPT_VERSION,
            warnings=warnings,
        )

    def diagnose(self, incident: Incident) -> Diagnosis:
        code_context = locate(incident, self.project_root)
        history = self.history_provider.similar_cases(incident, limit=3)
        prompt = build_prompt(incident, code_context, history)

        warnings: List[str] = []
        for provider in self.providers:
            if not provider.is_available():
                warnings.append(f"{provider.name}: unavailable (missing API key or disabled)")
                continue

            try:
                raw_text = self._generate_with_retries(provider, prompt)
            except Exception as exc:
                warnings.append(f"{provider.name}: {type(exc).__name__}: {exc}")
                continue

            try:
                payload = self._parse_payload(raw_text)
                return self._validate_and_build(incident, payload, code_context, provider, warnings)
            except (json.JSONDecodeError, ValidationError, ValueError) as parse_err:
                # One repair attempt with the same provider before falling back.
                repair_prompt = _build_repair_prompt(prompt, raw_text, str(parse_err))
                try:
                    repaired_text = self._generate_with_retries(provider, repair_prompt)
                    payload = self._parse_payload(repaired_text)
                    warnings.append(f"{provider.name}: succeeded after JSON repair attempt")
                    return self._validate_and_build(incident, payload, code_context, provider, warnings)
                except Exception as repair_err:
                    warnings.append(f"{provider.name}: invalid JSON ({repair_err})")
                    continue

        return Diagnosis(
            incident_id=incident.incident_id,
            root_cause="Diagnosis unavailable",
            confidence=0.0,
            proposed_patch=None,
            reasoning="All diagnosis providers failed or were unavailable.",
            provider_used="none",
            regression_test=None,
            model_name=None,
            prompt_version=PROMPT_VERSION,
            warnings=warnings,
        )
