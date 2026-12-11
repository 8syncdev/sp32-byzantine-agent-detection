"""Adapter translating SP32 signal scores into SP08/SP20 reputation and slashing payloads."""
from __future__ import annotations

from .models import DetectorConfig, SignalBreakdown, SlashingRecommendation


def build_recommendation(
    signals: SignalBreakdown,
    config: DetectorConfig,
) -> tuple[str, SlashingRecommendation]:
    """Map behavioral signals to (severity, SlashingRecommendation) for SP08 or SP20."""
    critical_divergence = min(1.0, max(0.70, config.divergence_threshold + 0.15))
    if (
        signals.evidence_mismatch_rate >= config.evidence_mismatch_threshold
        or (signals.collusion_score >= config.collusion_threshold and bool(signals.colluding_peers))
        or (
            signals.vote_evidence_divergence >= config.divergence_threshold
            and signals.vote_evidence_divergence >= critical_divergence
        )
    ):
        return (
            "CRITICAL",
            SlashingRecommendation(
                target_subproject="SP20",
                action_type="SLASH_PROPOSAL",
                reputation_delta=-35.0,
                slash_fraction=0.25,
            ),
        )

    if signals.vote_evidence_divergence >= config.divergence_threshold:
        return (
            "HIGH",
            SlashingRecommendation(
                target_subproject="SP20",
                action_type="SLASH_PROPOSAL",
                reputation_delta=-20.0,
                slash_fraction=0.10,
            ),
        )

    return (
        "WARNING",
        SlashingRecommendation(
            target_subproject="SP08",
            action_type="REPUTATION_PENALTY",
            reputation_delta=-10.0,
            slash_fraction=0.0,
        ),
    )
