"""Sliding-window Byzantine agent detector with honest-but-wrong false-positive guard,
equivocation detection, and persistent ABSTAIN withholding detection.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Sequence

from .models import (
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
from .slashing_adapter import build_recommendation


class ByzantineAgentDetector:
    """Monitors per-agent alert observations and raises structured SP32 flags."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        abstain_rate_threshold: float | None = None,
    ) -> None:
        if abstain_rate_threshold is not None and not (0.0 < abstain_rate_threshold <= 1.0):
            raise ValueError("abstain_rate_threshold must be in (0.0, 1.0]")
        self.config = config or DetectorConfig()
        self.abstain_rate_threshold = abstain_rate_threshold
        self._windows: dict[str, deque[AgentObservation]] = defaultdict(
            lambda: deque(maxlen=self.config.window_size)
        )
        self._counts: dict[str, int] = defaultdict(int)
        self._seen_alerts: dict[str, dict[str, AgentObservation]] = defaultdict(dict)
        self._flagged: dict[str, ByzantineFlag] = {}
        self._equivocation_proofs: dict[str, list[tuple[AgentObservation, AgentObservation]]] = defaultdict(list)
        self._flag_seq = 0

    def _check_equivocation(self, first: AgentObservation, second: AgentObservation) -> bool:
        """Return True if two submissions for the same (agent_id, alert_id) conflict."""
        vote_conflict = (
            first.vote != "ABSTAIN"
            and second.vote != "ABSTAIN"
            and first.vote != second.vote
        )
        digest_conflict = first.evidence_digest != second.evidence_digest
        return vote_conflict or digest_conflict

    def _raise_equivocation_flag(
        self,
        first: AgentObservation,
        second: AgentObservation,
    ) -> ByzantineFlag | None:
        agent_id = second.agent_id
        self._equivocation_proofs[agent_id].append((first, second))
        if agent_id in self._flagged:
            return None

        window = self._windows[agent_id]
        vote_div, _ = vote_evidence_divergence(window)
        timing_ratio = timing_anomaly_ratio(window, self.config.timing_delay_limit_ms)
        coll_score, peers = pairwise_collusion(
            agent_id,
            self._windows,
            self.config.min_alerts_before_flag,
            self.config.collusion_threshold,
        )
        signals = SignalBreakdown(
            vote_evidence_divergence=max(vote_div, 1.0),
            evidence_mismatch_rate=1.0,
            timing_anomaly_ratio=timing_ratio,
            collusion_score=coll_score,
            colluding_peers=peers,
        )
        self._flag_seq += 1
        flag = ByzantineFlag(
            flag_id=f"SP32-FLAG-{self._flag_seq:04d}",
            agent_id=agent_id,
            detected_at_alert=second.alert_id,
            alerts_observed=max(1, self._counts[agent_id]),
            severity="CRITICAL",
            recommended_action=SlashingRecommendation(
                target_subproject="SP20",
                action_type="SLASH_PROPOSAL",
                reputation_delta=-35.0,
                slash_fraction=0.25,
            ),
            signals=signals,
            evidence_alert_ids=[second.alert_id],
            summary=(
                f"Equivocation detected for {agent_id} on {second.alert_id} "
                f"(first vote={first.vote}, conflicting vote={second.vote})"
            ),
        )
        self._flagged[agent_id] = flag
        return flag

    def _record(self, obs: AgentObservation) -> tuple[bool, ByzantineFlag | None]:
        """Record an observation. Detects conflicting duplicates (equivocation) immediately."""
        seen = self._seen_alerts[obs.agent_id]
        if obs.alert_id in seen:
            prev = seen[obs.alert_id]
            if self._check_equivocation(prev, obs):
                return False, self._raise_equivocation_flag(prev, obs)
            return False, None

        seen[obs.alert_id] = obs
        self._windows[obs.agent_id].append(obs)
        self._counts[obs.agent_id] += 1
        return True, None

    def _evaluate(self, agent_id: str, latest_alert_id: str) -> ByzantineFlag | None:
        if agent_id in self._flagged:
            return None
        window = self._windows[agent_id]
        if len(window) < self.config.min_alerts_before_flag:
            return None

        vote_div, ev_mismatch = vote_evidence_divergence(window)
        timing_ratio = timing_anomaly_ratio(window, self.config.timing_delay_limit_ms)
        abst_rate = abstain_rate(window)
        coll_score, peers = pairwise_collusion(
            agent_id,
            self._windows,
            self.config.min_alerts_before_flag,
            self.config.collusion_threshold,
        )

        triggered_timing = timing_ratio >= self.config.timing_anomaly_ratio_threshold
        triggered_abstain = (
            self.abstain_rate_threshold is not None
            and abst_rate >= self.abstain_rate_threshold
        )

        # Explicit honest-but-wrong guard: isolated judgment errors within
        # honest_error_tolerance with valid evidence, normal timing, and normal participation.
        if (
            vote_div <= self.config.honest_error_tolerance
            and ev_mismatch == 0.0
            and not triggered_timing
            and not triggered_abstain
        ):
            return None

        triggered_divergence = (
            vote_div >= self.config.divergence_threshold
            or ev_mismatch >= self.config.evidence_mismatch_threshold
        )
        triggered_collusion = coll_score >= self.config.collusion_threshold and bool(peers)

        if not (
            triggered_divergence
            or triggered_timing
            or triggered_collusion
            or triggered_abstain
        ):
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
        if triggered_abstain:
            reasons.append(f"abstain_withholding={abst_rate:.2f}")

        evidence_alerts = [
            item.alert_id
            for item in window
            if (
                (item.vote != "ABSTAIN" and item.vote != item.consensus_outcome)
                or item.evidence_digest != item.expected_evidence_digest
                or item.response_time_ms > self.config.timing_delay_limit_ms
                or (triggered_abstain and item.vote == "ABSTAIN")
            )
        ] or [latest_alert_id]

        flag = ByzantineFlag(
            flag_id=f"SP32-FLAG-{self._flag_seq:04d}",
            agent_id=agent_id,
            detected_at_alert=latest_alert_id,
            alerts_observed=self._counts[agent_id],
            severity=severity,
            recommended_action=action,
            signals=signals,
            evidence_alert_ids=evidence_alerts,
            summary=f"Flagged {agent_id} after {self._counts[agent_id]} alerts ({'; '.join(reasons)})",
        )
        self._flagged[agent_id] = flag
        return flag

    def observe(self, obs: AgentObservation) -> ByzantineFlag | None:
        """Record one agent observation and evaluate causal state up to this arrival."""
        is_new, eq_flag = self._record(obs)
        if eq_flag is not None:
            return eq_flag
        if not is_new:
            return None
        return self._evaluate(obs.agent_id, obs.alert_id)

    def observe_round(self, observations: Sequence[AgentObservation]) -> list[ByzantineFlag]:
        """Record all observations for a finalized alert round, then evaluate symmetrically."""
        recorded: list[AgentObservation] = []
        flags: list[ByzantineFlag] = []
        for obs in observations:
            is_new, eq_flag = self._record(obs)
            if eq_flag is not None:
                flags.append(eq_flag)
            elif is_new:
                recorded.append(obs)
        for obs in recorded:
            flag = self._evaluate(obs.agent_id, obs.alert_id)
            if flag is not None:
                flags.append(flag)
        return flags

    @property
    def flagged_agents(self) -> dict[str, ByzantineFlag]:
        return dict(self._flagged)

    @property
    def equivocation_proofs(self) -> dict[str, list[tuple[AgentObservation, AgentObservation]]]:
        return {k: list(v) for k, v in self._equivocation_proofs.items()}

    def detection_latency(self, agent_id: str) -> int | None:
        flag = self._flagged.get(agent_id)
        return flag.alerts_observed if flag else None
