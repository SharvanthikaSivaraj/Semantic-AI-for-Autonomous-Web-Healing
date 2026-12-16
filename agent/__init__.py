from typing import Any, Optional, Sequence

from agent.exporter import Exporter, JsonlExporter
from agent.middleware import CaptureMiddleware
from agent.schema import AppEvent


def attach(
    app: Any,
    exporter: Optional[Exporter] = None,
    ignore_paths: Sequence[str] = ("/health",),
) -> Exporter:
    """Attach the capture middleware to a FastAPI/Starlette app in two lines."""
    resolved_exporter = exporter if exporter is not None else JsonlExporter()
    app.add_middleware(
        CaptureMiddleware,
        exporter=resolved_exporter,
        ignore_paths=ignore_paths,
    )
    return resolved_exporter


__all__ = [
    "AppEvent",
    "CaptureMiddleware",
    "Exporter",
    "JsonlExporter",
    "attach",
]
