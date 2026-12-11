"""SP32 Byzantine agent detection [WP7, EXT] for AgentChain-Sec."""

from .detector import ByzantineAgentDetector
from .models import (
    AgentObservation,
    ByzantineFlag,
    DetectorConfig,
    SignalBreakdown,
    SlashingRecommendation,
)
from .slashing_adapter import build_recommendation

__all__ = [
    "AgentObservation",
    "ByzantineAgentDetector",
    "ByzantineFlag",
    "DetectorConfig",
    "SignalBreakdown",
    "SlashingRecommendation",
    "build_recommendation",
]
