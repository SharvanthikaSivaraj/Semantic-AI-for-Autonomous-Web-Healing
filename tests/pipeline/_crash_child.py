"""Child process for the kill -9 recovery tests: runs the service lifespan until it is killed.

usage: python _crash_child.py <mode> <workdir>
  ok            LLM answers immediately (no patch -> NEEDS_ATTENTION)
  hang_llm      every LLM call blocks (simulates a slow provider in flight)
  hang_persist  persisting a detected incident blocks (detection done, persistence not)
Every LLM call appends a line to <workdir>/llm_calls.log so the parent can count calls across processes.
"""
import json
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient

from service.diagnosis.llm_provider import DiagnosisProvider, DiagnosisService
from service.knowledge.repository import KnowledgeRepository
from service.main import create_app
from service.pipeline import PipelineConfig

NO_PATCH = json.dumps(
    {"root_cause": "rc", "reasoning": "r", "confidence": 0.5, "proposed_patch": None, "regression_test": None}
)


def main() -> None:
    mode, workdir = sys.argv[1], Path(sys.argv[2])

    class ScriptedProvider(DiagnosisProvider):
        name = "scripted"
        model_name = "scripted"

        def generate(self, prompt: str, timeout: float = 30.0) -> str:
            with (workdir / "llm_calls.log").open("a") as f:
                f.write(mode + "\n")
            if mode == "hang_llm":
                time.sleep(3600)
            return NO_PATCH

    if mode == "hang_persist":
        def _hang(self, incident):
            (workdir / "persist_reached").write_text("1")
            time.sleep(3600)

        KnowledgeRepository.upsert_incident = _hang  # type: ignore[method-assign]

    target = workdir / "target"
    app = create_app(
        db_path=workdir / "k.db",
        target_repo_path=target,
        proposals_dir=workdir / "props",
        diagnosis_service=DiagnosisService([ScriptedProvider()], project_root=target, timeout=600, max_attempts=1),
        pipeline_config=PipelineConfig(signature_cooldown_seconds=0),
    )
    with TestClient(app):
        (workdir / f"ready_{mode}").write_text("1")
        time.sleep(3600)


if __name__ == "__main__":
    main()
