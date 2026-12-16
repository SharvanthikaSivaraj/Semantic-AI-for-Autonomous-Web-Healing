import logging
from typing import Optional

from service.delivery.discord_notifier import DiscordNotifier
from service.delivery.proposals import ProposalBundle, ProposalWriter
from service.detection.incident import Incident
from service.diagnosis.schema import Diagnosis
from service.pipeline import PipelineHooks
from service.resolution.schema import VerificationReport

logger = logging.getLogger(__name__)


class DeliveryHooks(PipelineHooks):
    """PipelineHooks implementation writing local proposal bundles and sending Discord alerts."""

    def __init__(
        self,
        proposal_writer: Optional[ProposalWriter] = None,
        discord: Optional[DiscordNotifier] = None,
    ) -> None:
        self.proposal_writer = proposal_writer or ProposalWriter()
        self.discord = discord or DiscordNotifier()

    def on_ready_for_review(
        self,
        incident: Incident,
        diagnosis: Diagnosis,
        verification: VerificationReport,
    ) -> None:
        bundle: Optional[ProposalBundle] = None
        try:
            bundle = self.proposal_writer.write(incident, diagnosis, verification)
        except Exception as exc:
            logger.warning("ProposalWriter failed for %s: %s", incident.incident_id, type(exc).__name__)

        try:
            proposal_dir = bundle.proposal_dir if bundle else f"proposals/{incident.incident_id[:8]}"
            self.discord.notify_ready_for_review(incident, diagnosis, verification, proposal_dir)
        except Exception as exc:
            logger.warning("Discord ready_for_review failed: %s", type(exc).__name__)

    def on_needs_attention(
        self,
        incident: Incident,
        diagnosis: Optional[Diagnosis],
        verification: Optional[VerificationReport],
    ) -> None:
        try:
            self.discord.notify_needs_attention(incident, diagnosis, verification)
        except Exception as exc:
            logger.warning("Discord needs_attention failed: %s", type(exc).__name__)

    def on_review_outcome(
        self,
        incident_id: str,
        decision: str,
        reason: Optional[str] = None,
        reviewer: str = "human",
    ) -> None:
        try:
            self.discord.notify_review_outcome(
                incident_id=incident_id,
                decision=decision,
                reason=reason,
                reviewer=reviewer,
            )
        except Exception as exc:
            logger.warning("Discord review_outcome failed: %s", type(exc).__name__)
