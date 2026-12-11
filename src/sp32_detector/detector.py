"""Sliding-window Byzantine agent detector with honest-but-wrong false-positive guard."""
from __future__ import annotations

from collections import defaultdict, deque

from .models import AgentObservation, ByzantineFlag, DetectorConfig, SignalBreakdown
from .signals import pairwise_collusion, timing_anomaly_ratio, vote_evidence_divergence
from .slashing_adapter import build_recommendation


class ByzantineAgentDetector:
    """Monitors per-agent alert observations and raises structured SP32 flags."""

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()
        self._windows: dict[str, deque[AgentObservation]] = defaultdict(
            lambda: deque(maxlen=self.config.window_size)
        )
        self._counts: dict[str, int] = defaultdict(int)
        self._flagged: dict[str, ByzantineFlag] = {}
        self._flag_seq = 0

    def observe(self, obs: AgentObservation) -> ByzantineFlag | None:
        """Record one agent observation and return a ByzantineFlag on first detection."""
        window = self._windows[obs.agent_id]
        window.append(obs)
        self._counts[obs.agent_id] += 1

        if obs.agent_id in self._flagged:
            return None
        if len(window) < self.config.min_alerts_before_flag:
            return None

        vote_div, ev_mismatch = vote_evidence_divergence(window)
        timing_ratio = timing_anomaly_ratio(window, self.config.timing_delay_limit_ms)
        coll_score, peers = pairwise_collusion(
            obs.agent_id,
            self._windows,
            self.config.min_alerts_before_flag,
            self.config.collusion_threshold,
        )

        # Honest-but-wrong guard: isolated honest judgment errors within tolerance
        # with valid evidence, normal timing, and no collusion are never flagged.
        triggered_divergence = (
            vote_div >= self.config.divergence_threshold
            or ev_mismatch >= self.config.evidence_mismatch_threshold
        )
        triggered_timing = timing_ratio >= self.config.timing_anomaly_ratio_threshold
        triggered_collusion = coll_score >= self.config.collusion_threshold and bool(peers)

        if not (triggered_divergence or triggered_timing or triggered_collusion):
            return None

        signals = SignalBreakdown(
            vote_evidence_divergence=vote_div,
            evidence_mismatch_rate=ev_mismatch,
            timing_anomaly_ratio=timing_ratio,
            collusion_score=coll_score,
            colluding_peers=peers,
        )
        severity, action = build_recommendation(signals, self.config)
        self._flag_seq += 1

        reasons: list[str] = []
        if triggered_divergence:
            reasons.append(f"divergence={vote_div:.2f}, evidence_mismatch={ev_mismatch:.2f}")
        if triggered_timing:
            reasons.append(f"late_ratio={timing_ratio:.2f}")
        if triggered_collusion:
            reasons.append(f"collusion={coll_score:.2f} with {','.join(peers)}")

        evidence_alerts = [
            item.alert_id
            for item in window
            if (
                item.vote != item.consensus_outcome
                or item.evidence_digest != item.expected_evidence_digest
                or item.response_time_ms > self.config.timing_delay_limit_ms
            )
        ] or [obs.alert_id]

        flag = ByzantineFlag(
            flag_id=f"SP32-FLAG-{self._flag_seq:04d}",
            agent_id=obs.agent_id,
            detected_at_alert=obs.alert_id,
            alerts_observed=self._counts[obs.agent_id],
            severity=severity,
            recommended_action=action,
            signals=signals,
            evidence_alert_ids=evidence_alerts,
            summary=f"Flagged {obs.agent_id} after {self._counts[obs.agent_id]} alerts ({'; '.join(reasons)})",
        )
        self._flagged[obs.agent_id] = flag
        return flag

    @property
    def flagged_agents(self) -> dict[str, ByzantineFlag]:
        return dict(self._flagged)

    def detection_latency(self, agent_id: str) -> int | None:
        flag = self._flagged.get(agent_id)
        return flag.alerts_observed if flag else None
