"""Behavioral signal computations over sliding windows of agent observations."""
from __future__ import annotations

from collections.abc import Mapping, Sequence

from .models import AgentObservation


def vote_evidence_divergence(window: Sequence[AgentObservation]) -> tuple[float, float]:
    """Return (vote_divergence_rate, evidence_mismatch_rate) in [0.0, 1.0].

    ABSTAIN votes are excluded from active wrong votes in v1.0.0 so abstention
    is tracked separately via abstain_rate rather than conflated with active lying.
    """
    if not window:
        return 0.0, 0.0
    n = len(window)
    vote_wrong = sum(
        1 for obs in window if obs.vote != "ABSTAIN" and obs.vote != obs.consensus_outcome
    )
    ev_wrong = sum(1 for obs in window if obs.evidence_digest != obs.expected_evidence_digest)
    return vote_wrong / n, ev_wrong / n


def abstain_rate(window: Sequence[AgentObservation]) -> float:
    """Return fraction of observations in the window where the agent abstained."""
    if not window:
        return 0.0
    return sum(1 for obs in window if obs.vote == "ABSTAIN") / len(window)


def timing_anomaly_ratio(window: Sequence[AgentObservation], limit_ms: float) -> float:
    """Return fraction of observations exceeding the allowed response latency."""
    if not window:
        return 0.0
    late = sum(1 for obs in window if obs.response_time_ms > limit_ms)
    return late / len(window)


def pairwise_collusion(
    agent_id: str,
    all_windows: Mapping[str, Sequence[AgentObservation]],
    min_shared_alerts: int,
    threshold: float,
) -> tuple[float, list[str]]:
    """Measure synchronized active wrong voting with peers over overlapping alerts.

    Returns (max_collusion_score, sorted_list_of_colluding_peers).
    """
    mine = {obs.alert_id: obs for obs in all_windows.get(agent_id, ())}
    if len(mine) < min_shared_alerts:
        return 0.0, []

    max_score = 0.0
    peers: list[str] = []
    for peer_id, peer_window in all_windows.items():
        if peer_id == agent_id:
            continue
        peer_map = {obs.alert_id: obs for obs in peer_window}
        shared_ids = mine.keys() & peer_map.keys()
        if len(shared_ids) < min_shared_alerts:
            continue
        joint_wrong = 0
        for aid in shared_ids:
            a = mine[aid]
            b = peer_map[aid]
            if (
                a.vote != "ABSTAIN"
                and a.vote == b.vote
                and a.vote != a.consensus_outcome
                and b.vote != b.consensus_outcome
            ):
                joint_wrong += 1
        score = joint_wrong / len(shared_ids)
        if score > max_score:
            max_score = score
        if score >= threshold:
            peers.append(peer_id)

    peers.sort()
    return max_score, peers
