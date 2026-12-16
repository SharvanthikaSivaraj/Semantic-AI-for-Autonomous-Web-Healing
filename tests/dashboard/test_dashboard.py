from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from dashboard.api_client import ApiUnavailable, DashboardApiClient

# Absolute path: newer Streamlit resolves relative AppTest paths against the calling test file.
DASHBOARD_APP = str(Path(__file__).resolve().parents[2] / "dashboard" / "app.py")


def test_api_client_mock_transport_and_unavailable():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/stats":
            return httpx.Response(200, json={"counts_by_status": {"PENDING_APPROVAL": 1}})
        if request.url.path == "/incidents":
            return httpx.Response(200, json=[])
        return httpx.Response(404, json={"detail": "Not found"})

    client = DashboardApiClient(
        base_url="http://testserver",
        api_key="k" * 20,
        transport=httpx.MockTransport(handler),
    )
    assert client.stats()["counts_by_status"]["PENDING_APPROVAL"] == 1
    assert client.list_incidents() == []
    assert client.get_proposal("missing") is None

    def down_handler(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    down_client = DashboardApiClient(
        base_url="http://testserver",
        api_key="k" * 20,
        transport=httpx.MockTransport(down_handler),
    )
    with pytest.raises(ApiUnavailable):
        down_client.stats()


def _mock_dashboard_client(status: str = "PENDING_APPROVAL") -> DashboardApiClient:
    inc_id = "12345678-aaaa-bbbb-cccc-1234567890ab"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/stats":
            return httpx.Response(
                200,
                json={
                    "counts_by_status": {status: 1},
                    "verified_rate": 1.0,
                    "approval_rate": 0.0,
                    "ready_latency_median_s": 2.5,
                    "ready_latency_p90_s": 2.5,
                    "total_llm_diagnosed": 1,
                },
            )
        if request.url.path == "/incidents":
            return httpx.Response(
                200,
                json=[
                    {
                        "incident_id": inc_id,
                        "created_at": "2026-12-07T00:00:00Z",
                        "last_seen_at": "2026-12-07T00:00:00Z",
                        "route": "/orders/{order_id}",
                        "anomaly_type": "NEW_EXCEPTION",
                        "severity": "HIGH",
                        "bug_category": "null_handling",
                        "status": status,
                        "signature": "sig-1",
                        "occurrence_count": 2,
                        "evidence": [],
                    }
                ],
            )
        if request.url.path == f"/incidents/{inc_id}":
            return httpx.Response(
                200,
                json={
                    "incident": {
                        "incident_id": inc_id,
                        "status": status,
                        "route": "/orders/{order_id}",
                        "evidence": [],
                    },
                    "diagnosis": {
                        "root_cause": "Missing null check",
                        "reasoning": "order is None",
                        "confidence": 0.9,
                        "provider_used": "fake",
                        "regression_test": "def test_r():\n    assert True\n",
                    },
                    "verification": {
                        "status": "verified",
                        "diff": "--- a/demo_app/main.py\n+++ b/demo_app/main.py\n",
                        "report": {"regression_red_to_green": True, "fixed_existing_tests": [], "checks": []},
                    },
                    "reviews": [],
                },
            )
        if request.url.path == f"/incidents/{inc_id}/proposal":
            return httpx.Response(
                200,
                json={
                    "fix_patch": "--- a/demo_app/main.py\n+++ b/demo_app/main.py\n",
                    "report_md": "# Report",
                    "regression_test": "def test_r():\n    assert True\n",
                    "applicable": True,
                    "applicability_detail": "Applies cleanly",
                },
            )
        return httpx.Response(404)

    return DashboardApiClient(
        base_url="http://testserver",
        api_key="k" * 20,
        transport=httpx.MockTransport(handler),
    )


def test_streamlit_dashboard_renders_and_gates_approve_button(monkeypatch):
    monkeypatch.setattr("dashboard.api_client.DashboardApiClient", lambda: _mock_dashboard_client("PENDING_APPROVAL"))
    at = AppTest.from_file(DASHBOARD_APP).run(timeout=60)
    assert not at.exception
    button_labels = [b.label for b in at.button]
    assert "Approve" in button_labels
    assert "Reject" in button_labels
    assert len(at.get("download_button")) >= 2

    # Non-PENDING_APPROVAL status must not render Approve button.
    monkeypatch.setattr("dashboard.api_client.DashboardApiClient", lambda: _mock_dashboard_client("APPROVED"))
    at2 = AppTest.from_file(DASHBOARD_APP).run(timeout=60)
    assert not at2.exception
    assert "Approve" not in [b.label for b in at2.button]
