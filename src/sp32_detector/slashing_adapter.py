"""Adapter translating SP32 signal scores into SP08/SP20 reputation and slashing payloads."""
from __future__ import annotations

import hashlib

from .models import ByzantineFlag, DetectorConfig, SignalBreakdown, SlashingRecommendation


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


def to_sp08_update_payload(
    flag: ByzantineFlag,
    agent_did: str | None = None,
    ref_hash: str | None = None,
) -> dict:
    """Format an SP32 ByzantineFlag for SP08's IReputation.update (ByzantineVote outcome).

    Follows the shared framework ReputationEvent and SP08 PR #1 schema conventions:
    - outcome matches IReputation.Outcome.ByzantineVote (index 2)
    - delta_bp converts percentage-style reputation_delta into basis points (-10000..0)
    - ref is a 0x-prefixed 32-byte digest referencing the flag and alert
    """
    did = agent_did or f"did:web:agentchain.example#{flag.agent_id}"
    if ref_hash is None:
        raw = f"{flag.flag_id}:{flag.agent_id}:{flag.detected_at_alert}".encode()
        ref_hash = "0x" + hashlib.sha256(raw).hexdigest()
    delta_bp = max(-10000, min(0, int(round(flag.recommended_action.reputation_delta * 100))))
    return {
        "agent_did": did,
        "outcome": "ByzantineVote",
        "outcome_index": 2,
        "delta_bp": delta_bp,
        "slash_fraction": flag.recommended_action.slash_fraction,
        "target_subproject": flag.recommended_action.target_subproject,
        "ref": ref_hash,
        "flag_id": flag.flag_id,
        "severity": flag.severity,
    }
