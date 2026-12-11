"""Typed data models matching frozen SP32 JSON schemas (v1.0.0)."""
from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class AgentObservation:
    alert_id: str
    round_index: int
    agent_id: str
    vote: str  # "CONFIRM" | "REJECT" | "ABSTAIN"
    evidence_digest: str
    expected_evidence_digest: str
    consensus_outcome: str  # "CONFIRM" | "REJECT"
    response_time_ms: float
    submitted_at: float
    vote_confidence: float = 1.0
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "alert_id": self.alert_id,
            "round_index": self.round_index,
            "agent_id": self.agent_id,
            "vote": self.vote,
            "evidence_digest": self.evidence_digest,
            "expected_evidence_digest": self.expected_evidence_digest,
            "consensus_outcome": self.consensus_outcome,
            "response_time_ms": self.response_time_ms,
            "submitted_at": self.submitted_at,
            "vote_confidence": self.vote_confidence,
        }


@dataclass(frozen=True)
class DetectorConfig:
    window_size: int = 12
    min_alerts_before_flag: int = 5
    divergence_threshold: float = 0.55
    evidence_mismatch_threshold: float = 0.30
    honest_error_tolerance: float = 0.25
    timing_delay_limit_ms: float = 800.0
    timing_anomaly_ratio_threshold: float = 0.60
    collusion_threshold: float = 0.50
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.window_size < 4:
            raise ValueError("window_size must be >= 4")
        if self.min_alerts_before_flag < 3:
            raise ValueError("min_alerts_before_flag must be >= 3")
        if self.min_alerts_before_flag > self.window_size:
            raise ValueError("min_alerts_before_flag must be <= window_size")
        for name in (
            "divergence_threshold",
            "evidence_mismatch_threshold",
            "honest_error_tolerance",
            "timing_anomaly_ratio_threshold",
            "collusion_threshold",
        ):
            val = getattr(self, name)
            if not (0.0 <= val <= 1.0):
                raise ValueError(f"{name} must be in [0.0, 1.0]")
        if self.honest_error_tolerance >= self.divergence_threshold:
            raise ValueError("honest_error_tolerance must be < divergence_threshold")
        if self.timing_delay_limit_ms <= 0:
            raise ValueError("timing_delay_limit_ms must be > 0")

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "window_size": self.window_size,
            "min_alerts_before_flag": self.min_alerts_before_flag,
            "divergence_threshold": self.divergence_threshold,
            "evidence_mismatch_threshold": self.evidence_mismatch_threshold,
            "honest_error_tolerance": self.honest_error_tolerance,
            "timing_delay_limit_ms": self.timing_delay_limit_ms,
            "timing_anomaly_ratio_threshold": self.timing_anomaly_ratio_threshold,
            "collusion_threshold": self.collusion_threshold,
        }


@dataclass(frozen=True)
class SignalBreakdown:
    vote_evidence_divergence: float
    evidence_mismatch_rate: float
    timing_anomaly_ratio: float
    collusion_score: float
    colluding_peers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "vote_evidence_divergence": round(self.vote_evidence_divergence, 4),
            "evidence_mismatch_rate": round(self.evidence_mismatch_rate, 4),
            "timing_anomaly_ratio": round(self.timing_anomaly_ratio, 4),
            "collusion_score": round(self.collusion_score, 4),
            "colluding_peers": list(self.colluding_peers),
        }


@dataclass(frozen=True)
class SlashingRecommendation:
    target_subproject: str  # "SP08" | "SP20"
    action_type: str  # "REPUTATION_PENALTY" | "SLASH_PROPOSAL"
    reputation_delta: float
    slash_fraction: float

    def to_dict(self) -> dict:
        return {
            "target_subproject": self.target_subproject,
            "action_type": self.action_type,
            "reputation_delta": self.reputation_delta,
            "slash_fraction": self.slash_fraction,
        }


@dataclass(frozen=True)
class ByzantineFlag:
    flag_id: str
    agent_id: str
    detected_at_alert: str
    alerts_observed: int
    severity: str  # "WARNING" | "HIGH" | "CRITICAL"
    recommended_action: SlashingRecommendation
    signals: SignalBreakdown
    evidence_alert_ids: list[str]
    summary: str
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "flag_id": self.flag_id,
            "agent_id": self.agent_id,
            "detected_at_alert": self.detected_at_alert,
            "alerts_observed": self.alerts_observed,
            "severity": self.severity,
            "recommended_action": self.recommended_action.to_dict(),
            "signals": self.signals.to_dict(),
            "evidence_alert_ids": list(self.evidence_alert_ids),
            "summary": self.summary,
        }
