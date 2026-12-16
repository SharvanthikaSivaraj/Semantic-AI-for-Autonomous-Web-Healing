import logging
import os
from typing import Optional

from groq import Groq

from service.diagnosis.llm_provider import DiagnosisProvider
from service.key_policy import llm_key_problem

logger = logging.getLogger(__name__)

DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"


class GroqProvider(DiagnosisProvider):
    """DiagnosisProvider backed by the Groq Python SDK."""

    name = "groq"

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")
        self.model_name = model_name or os.getenv("GROQ_MODEL") or DEFAULT_GROQ_MODEL
        self._warned = False

    def is_available(self) -> bool:
        problem = llm_key_problem(self.api_key)
        if problem is not None and self.api_key and not self._warned:
            self._warned = True
            logger.warning("GROQ_API_KEY %s; the groq provider is unavailable (value not shown).", problem)
        return problem is None

    def generate(self, prompt: str, timeout: float = 30.0) -> str:
        if not self.is_available():
            raise RuntimeError("GROQ_API_KEY is not configured")

        client = Groq(api_key=self.api_key, timeout=timeout)
        completion = client.chat.completions.create(
            model=self.model_name,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1,
            response_format={"type": "json_object"},
        )
        return completion.choices[0].message.content or ""
