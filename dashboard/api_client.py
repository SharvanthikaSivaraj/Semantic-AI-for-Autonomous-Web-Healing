import os
from typing import Any, Dict, List, Optional

import httpx


class ApiUnavailable(Exception):
    """Raised when the backend healing service cannot be reached."""


class ApiError(Exception):
    """Raised when the backend service returns a 4xx/5xx error."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"API error {status_code}: {detail}")


class DashboardApiClient:
    """HTTP-only client for the Autonomous Web Healing backend service."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = 10.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("DASHBOARD_API_URL") or "http://127.0.0.1:8100").rstrip("/")
        self._api_key = api_key if api_key is not None else os.getenv("SERVICE_API_KEY", "")
        self.timeout = timeout
        self._transport = transport

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        headers = dict(kwargs.pop("headers", {}))
        if self._api_key:
            headers["X-API-Key"] = self._api_key

        client_kwargs: Dict[str, Any] = {
            "base_url": self.base_url,
            "timeout": self.timeout,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            with httpx.Client(**client_kwargs) as client:
                resp = client.request(method, path, headers=headers, **kwargs)
        except httpx.RequestError as exc:
            raise ApiUnavailable(f"Service unreachable at {self.base_url}: {type(exc).__name__}") from exc

        if resp.status_code >= 400:
            detail = resp.text
            try:
                detail = resp.json().get("detail", detail)
            except Exception:
                pass
            raise ApiError(resp.status_code, str(detail))

        return resp.json()

    def list_incidents(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = {"limit": limit, "offset": offset}
        if status:
            params["status"] = status
        return self._request("GET", "/incidents", params=params)

    def get_incident(self, incident_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/incidents/{incident_id}")

    def get_proposal(self, incident_id: str) -> Optional[Dict[str, Any]]:
        try:
            return self._request("GET", f"/incidents/{incident_id}/proposal")
        except ApiError as exc:
            if exc.status_code == 404:
                return None
            raise

    def stats(self) -> Dict[str, Any]:
        return self._request("GET", "/stats")

    def approve(self, incident_id: str, reviewer: str = "human") -> Dict[str, Any]:
        return self._request("POST", f"/incidents/{incident_id}/approve", json={"reviewer": reviewer})

    def reject(self, incident_id: str, reason: str, reviewer: str = "human") -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/incidents/{incident_id}/reject",
            json={"reason": reason, "reviewer": reviewer},
        )

    def rerun(self, incident_id: str) -> Dict[str, Any]:
        return self._request("POST", f"/incidents/{incident_id}/rerun")
