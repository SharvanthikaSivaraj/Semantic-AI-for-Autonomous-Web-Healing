from collections import deque
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import time
from typing import Any, Deque, Dict, List, Optional

import httpx

from service.delivery.trace_format import display_path, format_trace_for_humans, scrub_paths
from service.detection.incident import Incident
from service.diagnosis.context_builder import redact
from service.diagnosis.schema import Diagnosis
from service.resolution.schema import VerificationReport

logger = logging.getLogger(__name__)

_PLACEHOLDER_WEBHOOK = "your_discord_webhook_here"


def _clean_discord_text(text: str, max_len: int) -> str:
    cleaned = redact(text or "").replace("`", "\\`")
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _build_payload(embed: Dict[str, Any]) -> Dict[str, Any]:
    # Enforce Discord limits: title<=256, description<=4096, field value<=1024, total<=6000.
    if "title" in embed and embed["title"]:
        embed["title"] = _clean_discord_text(str(embed["title"]), 256)
    if "description" in embed and embed["description"]:
        embed["description"] = _clean_discord_text(str(embed["description"]), 4096)
    fields: List[Dict[str, Any]] = []
    for f in embed.get("fields", [])[:25]:
        fields.append(
            {
                "name": _clean_discord_text(str(f.get("name", "")), 256),
                "value": _clean_discord_text(str(f.get("value", "")), 1024),
                "inline": bool(f.get("inline", False)),
            }
        )
    if fields:
        embed["fields"] = fields
    return {
        "allowed_mentions": {"parse": []},
        "embeds": [embed],
    }


class DiscordNotifier:
    """Sends sanitized Discord webhook alerts without ever logging the webhook URL."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        dry_run: Optional[bool] = None,
        per_minute_limit: int = 20,
        dry_run_dir: Optional[Path | str] = None,
        transport: Optional[httpx.BaseTransport] = None,
        project_root: Optional[Path | str] = None,
    ) -> None:
        # Paths and stack traces in messages are shown repo-relative / `~`-based.
        self.project_root = Path(project_root or os.getenv("TARGET_APP_PATH") or ".")
        raw_url = webhook_url if webhook_url is not None else os.getenv("DISCORD_WEBHOOK_URL", "")
        self._webhook_url = raw_url.strip()
        self.dry_run = (
            dry_run
            if dry_run is not None
            else (os.getenv("DRY_RUN_DELIVERY", "0") == "1")
        )
        self.per_minute_limit = per_minute_limit
        self.dry_run_dir = Path(dry_run_dir or "delivery_preview")
        self._transport = transport
        self._send_times: Deque[float] = deque()

    @property
    def enabled(self) -> bool:
        return self.dry_run or bool(self._webhook_url and self._webhook_url != _PLACEHOLDER_WEBHOOK)

    def _within_rate_limit(self) -> bool:
        now = time.monotonic()
        while self._send_times and (now - self._send_times[0]) > 60.0:
            self._send_times.popleft()
        if len(self._send_times) >= self.per_minute_limit:
            return False
        self._send_times.append(now)
        return True

    def _send(self, incident_id: str, payload: Dict[str, Any]) -> bool:
        if not self.enabled:
            return False

        if self.dry_run:
            try:
                self.dry_run_dir.mkdir(parents=True, exist_ok=True)
                out = self.dry_run_dir / f"{incident_id[:8]}-discord.json"
                out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                return True
            except Exception as exc:
                logger.warning("Discord dry-run write failed: %s", type(exc).__name__)
                return False

        if not self._within_rate_limit():
            logger.warning("Discord rate limit (%d/min) reached; dropping alert", self.per_minute_limit)
            return False

        try:
            client_kwargs: Dict[str, Any] = {"timeout": 10.0}
            if self._transport is not None:
                client_kwargs["transport"] = self._transport
            with httpx.Client(**client_kwargs) as client:
                resp = client.post(self._webhook_url, json=payload)
                if resp.status_code == 429:
                    retry_after = 1.0
                    try:
                        retry_after = float(resp.json().get("retry_after", 1.0))
                    except Exception:
                        pass
                    time.sleep(min(max(0.0, retry_after), 5.0))
                    resp = client.post(self._webhook_url, json=payload)
                return 200 <= resp.status_code < 300
        except Exception as exc:
            # Never log self._webhook_url or raw exception string that could embed the URL.
            logger.warning("Discord webhook send failed (%s)", type(exc).__name__)
            return False

    def _trace_field(self, incident: Incident) -> Optional[Dict[str, Any]]:
        for ev in reversed(incident.evidence or []):
            if isinstance(ev, dict) and ev.get("stack_trace"):
                text = format_trace_for_humans(ev["stack_trace"], self.project_root, max_project_frames=3, max_chars=900)
                return {"name": "Stack trace (project frames)", "value": text, "inline": False}
        return None

    def notify_ready_for_review(
        self,
        incident: Incident,
        diagnosis: Diagnosis,
        verification: VerificationReport,
        proposal_dir: Path | str,
    ) -> bool:
        dashboard_url = os.getenv("DASHBOARD_PUBLIC_URL", "").strip()
        fields = [
            {"name": "Route", "value": incident.route, "inline": True},
            {"name": "Severity", "value": incident.severity.value, "inline": True},
            {"name": "Confidence", "value": f"{diagnosis.confidence:.2f}", "inline": True},
            {"name": "Verification", "value": f"{verification.status} (verified)", "inline": True},
            {"name": "Proposal Folder", "value": display_path(proposal_dir, self.project_root), "inline": False},
        ]
        trace = self._trace_field(incident)
        if trace:
            fields.append(trace)
        if dashboard_url:
            fields.append({"name": "Dashboard", "value": dashboard_url, "inline": False})

        embed = {
            "title": f"Ready for Review: {incident.route} ({incident.incident_id[:8]})",
            "description": scrub_paths(diagnosis.root_cause, self.project_root),
            "color": 0x2ECC71,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "fields": fields,
        }
        return self._send(incident.incident_id, _build_payload(embed))

    def notify_needs_attention(
        self,
        incident: Incident,
        diagnosis: Optional[Diagnosis] = None,
        verification: Optional[VerificationReport] = None,
    ) -> bool:
        reason = "Requires human inspection."
        if verification is not None:
            reason = f"Verification status: {verification.status}"
        elif diagnosis is not None:
            reason = scrub_paths(diagnosis.root_cause, self.project_root)
        fields = [
            {"name": "Incident ID", "value": incident.incident_id, "inline": True},
            {"name": "Category", "value": incident.bug_category.value, "inline": True},
        ]
        trace = self._trace_field(incident)
        if trace:
            fields.append(trace)
        embed = {
            "title": f"Needs Attention: {incident.route} ({incident.incident_id[:8]})",
            "description": reason,
            "color": 0xE67E22,
            "fields": fields,
        }
        return self._send(incident.incident_id, _build_payload(embed))

    def notify_review_outcome(
        self,
        incident_id: str,
        decision: str,
        reason: Optional[str] = None,
        reviewer: str = "human",
    ) -> bool:
        embed = {
            "title": f"Review {decision.upper()}: {incident_id[:8]}",
            "description": reason or f"Decision recorded by {reviewer}.",
            "color": 0x3498DB if decision in ("approved", "merged") else 0xE74C3C,
            "fields": [
                {"name": "Reviewer", "value": reviewer, "inline": True},
                {"name": "Decision", "value": decision, "inline": True},
            ],
        }
        return self._send(incident_id, _build_payload(embed))
