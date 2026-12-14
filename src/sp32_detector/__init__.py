"""SP32: Byzantine Agent Detection package."""
from .detector import ByzantineAgentDetector
from .models import (
    SCHEMA_VERSION,
    AgentObservation,
    ByzantineFlag,
    DetectorConfig,
    SignalBreakdown,
    SlashingRecommendation,
)
from .signals import (
    abstain_rate,
    pairwise_collusion,
    timing_anomaly_ratio,
    vote_evidence_divergence,
)
from .slashing_adapter import build_recommendation, to_sp08_update_payload

__all__ = [
    "SCHEMA_VERSION",
    "AgentObservation",
    "ByzantineAgentDetector",
    "ByzantineFlag",
    "DetectorConfig",
    "SignalBreakdown",
    "SlashingRecommendation",
    "abstain_rate",
    "build_recommendation",
    "pairwise_collusion",
    "timing_anomaly_ratio",
    "to_sp08_update_payload",
    "vote_evidence_divergence",
]
