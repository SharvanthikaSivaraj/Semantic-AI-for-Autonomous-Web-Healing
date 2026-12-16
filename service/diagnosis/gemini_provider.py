import logging
import os
from typing import Optional

from google import genai
from google.genai import types

from service.diagnosis.llm_provider import DiagnosisProvider
from service.key_policy import llm_key_problem

logger = logging.getLogger(__name__)

DEFAULT_GEMINI_MODEL = "gemini-3.8-flash"


class GeminiProvider(DiagnosisProvider):
    """DiagnosisProvider backed by Google's google-genai SDK."""

    name = "gemini"

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
    ) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")
        self.model_name = model_name or os.getenv("GEMINI_MODEL") or DEFAULT_GEMINI_MODEL
        self._warned = False

    def is_available(self) -> bool:
        problem = llm_key_problem(self.api_key)
        if problem is not None and self.api_key and not self._warned:
            self._warned = True
            logger.warning("GEMINI_API_KEY %s; the gemini provider is unavailable (value not shown).", problem)
        return problem is None

    def generate(self, prompt: str, timeout: float = 30.0) -> str:
        if not self.is_available():
            raise RuntimeError("GEMINI_API_KEY is not configured")

        client = genai.Client(
            api_key=self.api_key,
            http_options=types.HttpOptions(timeout=max(1, int(timeout * 1000))),  # milliseconds
        )
        response = client.models.generate_content(
            model=self.model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.1,
                response_mime_type="application/json",
            ),
        )
        return response.text or ""
