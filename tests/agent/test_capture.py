import json
from pathlib import Path
from typing import List

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from agent import AppEvent, Exporter, JsonlExporter, attach


class InMemoryExporter(Exporter):
    def __init__(self) -> None:
        self.events: List[AppEvent] = []
        self.closed = False

    def export(self, event: AppEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        self.closed = True


class FailingExporter(Exporter):
    def export(self, event: AppEvent) -> None:
        raise RuntimeError("exporter boom")

    def close(self) -> None:
        pass


def _make_app(exporter: Exporter) -> FastAPI:
    app = FastAPI()
    attach(app, exporter=exporter)

    @app.get("/items/{item_id}")
    def get_item(item_id: int, search: str = ""):
        return {"item_id": item_id, "search": search}

    @app.get("/boom")
    def boom():
        raise ValueError("something broke")

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app


def test_200_request_records_route_template_and_latency():
    exporter = InMemoryExporter()
    app = _make_app(exporter)
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/items/42")
    assert response.status_code == 200
    assert len(exporter.events) == 1

    event = exporter.events[0]
    assert event.route == "/items/{item_id}"
    assert event.method == "GET"
    assert event.status_code == 200
    assert event.latency_ms > 0
    assert event.exception_type is None
    assert event.request_meta["path_params"] == {"item_id": "42"}


def test_unhandled_exception_records_500_and_reraises():
    exporter = InMemoryExporter()
    app = _make_app(exporter)

    # With raise_server_exceptions=False, Starlette catches the re-raised exception as 500.
    client_no_raise = TestClient(app, raise_server_exceptions=False)
    response = client_no_raise.get("/boom")
    assert response.status_code == 500
    assert len(exporter.events) == 1

    event = exporter.events[0]
    assert event.status_code == 500
    assert event.exception_type == "ValueError"
    assert event.exception_message == "something broke"
    assert event.stack_trace and "ValueError: something broke" in event.stack_trace

    # Verify the exception is actually re-raised to the framework.
    client_raise = TestClient(app, raise_server_exceptions=True)
    with pytest.raises(ValueError, match="something broke"):
        client_raise.get("/boom")


def test_query_values_and_auth_header_never_stored():
    exporter = InMemoryExporter()
    app = _make_app(exporter)
    client = TestClient(app, raise_server_exceptions=False)

    secret_query = "super_secret_query_val"
    secret_token = "Bearer top_secret_token_123"
    response = client.get(
        f"/items/7?search={secret_query}&filter=active",
        headers={
            "Authorization": secret_token,
            "Cookie": "session=secret_cookie",
            "X-API-Key": "secret_api_key",
            "User-Agent": "pytest-agent",
        },
    )
    assert response.status_code == 200
    assert len(exporter.events) == 1

    serialized = exporter.events[0].model_dump_json()
    assert secret_query not in serialized
    assert secret_token not in serialized
    assert "secret_cookie" not in serialized
    assert "secret_api_key" not in serialized

    meta = exporter.events[0].request_meta
    assert meta["query_keys"] == ["search", "filter"]
    assert meta["has_auth_header"] is True
    assert meta["user_agent"] == "pytest-agent"


def test_ignored_paths_produce_no_event():
    exporter = InMemoryExporter()
    app = _make_app(exporter)
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/health")
    assert response.status_code == 200
    assert exporter.events == []


def test_failing_exporter_does_not_break_request():
    app = _make_app(FailingExporter())
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/items/1")
    assert response.status_code == 200
    assert response.json()["item_id"] == 1


def test_jsonl_exporter_writes_valid_json_lines(tmp_path: Path):
    log_file = tmp_path / "events.jsonl"
    exporter = JsonlExporter(file_path=log_file)

    e1 = AppEvent(route="/a", method="GET", status_code=200, latency_ms=1.5)
    e2 = AppEvent(route="/b", method="POST", status_code=201, latency_ms=2.5)
    exporter.export(e1)
    exporter.export(e2)
    exporter.close()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2

    parsed = [AppEvent.model_validate(json.loads(line)) for line in lines]
    assert [p.route for p in parsed] == ["/a", "/b"]
    assert [p.status_code for p in parsed] == [200, 201]
