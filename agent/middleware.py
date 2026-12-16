import time
import traceback
from typing import Any, Optional, Sequence
from urllib.parse import parse_qsl

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agent.exporter import Exporter, JsonlExporter
from agent.schema import AppEvent


def _build_request_meta(scope: Scope) -> dict[str, Any]:
    """Extract a sanitized request snapshot without sensitive headers or body data."""
    raw_query = scope.get("query_string", b"")
    query_str = raw_query.decode("latin-1") if isinstance(raw_query, (bytes, bytearray)) else str(raw_query)
    # Record query parameter keys only (never values) while preserving order.
    query_keys = list(dict.fromkeys(k for k, _ in parse_qsl(query_str, keep_blank_values=True)))

    raw_path_params = scope.get("path_params") or {}
    path_params = dict(raw_path_params) if isinstance(raw_path_params, dict) else {}

    content_length: Optional[int] = None
    user_agent: Optional[str] = None
    has_auth_header = False

    for raw_name, raw_value in scope.get("headers", ()):
        name = raw_name.decode("latin-1").lower()
        if name == "authorization":
            has_auth_header = True
        elif name == "content-length":
            try:
                content_length = int(raw_value.decode("latin-1"))
            except ValueError:
                content_length = None
        elif name == "user-agent":
            user_agent = raw_value.decode("latin-1")
        # Intentionally ignore cookie, x-api-key, and all other sensitive headers.

    return {
        "query_keys": query_keys,
        "path_params": path_params,
        "content_length": content_length,
        "user_agent": user_agent,
        "has_auth_header": has_auth_header,
    }


class CaptureMiddleware:
    """Pure ASGI middleware that captures request latency, route templates, and exceptions."""

    def __init__(
        self,
        app: ASGIApp,
        exporter: Optional[Exporter] = None,
        ignore_paths: Sequence[str] = ("/health",),
    ) -> None:
        self.app = app
        self.exporter: Exporter = exporter if exporter is not None else JsonlExporter()
        self.ignore_paths = set(ignore_paths)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        raw_path = scope.get("path", "")
        if raw_path in self.ignore_paths:
            await self.app(scope, receive, send)
            return

        start = time.perf_counter()
        status_code = 500
        exception_type: Optional[str] = None
        exception_message: Optional[str] = None
        stack_trace: Optional[str] = None

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            exception_type = type(exc).__name__
            exception_message = str(exc)
            stack_trace = traceback.format_exc()
            status_code = 500
            raise
        finally:
            try:
                route_obj = scope.get("route")
                # Prefer FastAPI/Starlette route template (e.g. "/orders/{order_id}") over raw path.
                route = getattr(route_obj, "path", None) or raw_path
                if route not in self.ignore_paths:
                    latency_ms = (time.perf_counter() - start) * 1000.0
                    event = AppEvent(
                        route=route,
                        method=scope.get("method", "GET"),
                        status_code=status_code,
                        latency_ms=latency_ms,
                        exception_type=exception_type,
                        exception_message=exception_message,
                        stack_trace=stack_trace,
                        request_meta=_build_request_meta(scope),
                    )
                    self.exporter.export(event)
            except Exception:
                # Telemetry failures must never affect the host application.
                pass
