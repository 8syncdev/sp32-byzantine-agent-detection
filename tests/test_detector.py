"""Behavioral unit tests for SP32 ByzantineAgentDetector."""
from __future__ import annotations

import hashlib

import pytest

from sp32_detector import AgentObservation, ByzantineAgentDetector, DetectorConfig
from sp32_detector.demo import run_simulation


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def test_planted_byzantine_liar_flagged_within_n_alerts():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5))
    flag = None
    for i in range(10):
        good = _h(f"ev-{i}")
        bad = _h(f"fake-{i}")
        flag = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="byz-liar",
                vote="REJECT",
                evidence_digest=bad,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=90.0,
                submitted_at=1000.0 + i,
            )
        )
        if flag:
            break
    assert flag is not None
    assert flag.alerts_observed <= 6
    assert flag.severity == "CRITICAL"
    assert flag.recommended_action.target_subproject == "SP20"
    assert flag.recommended_action.action_type == "SLASH_PROPOSAL"


def test_honest_but_wrong_agent_not_flagged():
    det = ByzantineAgentDetector(DetectorConfig())
    # 25% honest errors at tolerance boundary (3 of 12 per window), valid evidence, normal latency
    wrong_rounds = {1, 5, 9, 13, 17}
    for i in range(20):
        good = _h(f"ev-{i}")
        flag = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="honest-but-wrong",
                vote="REJECT" if i in wrong_rounds else "CONFIRM",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=120.0,
                submitted_at=1000.0 + i,
            )
        )
        assert flag is None
    assert "honest-but-wrong" not in det.flagged_agents


def test_timing_staller_triggers_sp08_reputation_penalty():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5, timing_delay_limit_ms=800.0))
    flag = None
    for i in range(8):
        good = _h(f"ev-{i}")
        flag = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="staller",
                vote="CONFIRM",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=1350.0,
                submitted_at=1000.0 + i,
            )
        )
        if flag:
            break
    assert flag is not None
    assert flag.severity == "WARNING"
    assert flag.recommended_action.target_subproject == "SP08"
    assert flag.recommended_action.action_type == "REPUTATION_PENALTY"
    assert flag.recommended_action.reputation_delta < 0


def test_high_severity_divergence_without_forged_evidence_or_collusion():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5))
    flag = None
    # 3 wrong out of 5 = 0.60 (>= 0.55 divergence_threshold, < 0.70 critical)
    for i in range(5):
        good = _h(f"ev-{i}")
        flag = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="solo-divergent",
                vote="REJECT" if i < 3 else "CONFIRM",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=110.0,
                submitted_at=1000.0 + i,
            )
        )
    assert flag is not None
    assert flag.severity == "HIGH"
    assert flag.recommended_action.target_subproject == "SP20"
    assert flag.recommended_action.slash_fraction == 0.10


def test_colluding_pair_detected_symmetrically_via_observe_round():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5))
    for i in range(6):
        good = _h(f"ev-{i}")
        round_obs = [
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id=peer,
                vote="REJECT",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=100.0,
                submitted_at=1000.0 + i,
            )
            for peer in ("coll-a", "coll-b")
        ]
        det.observe_round(round_obs)
    assert "coll-a" in det.flagged_agents
    assert "coll-b" in det.flagged_agents
    assert "coll-b" in det.flagged_agents["coll-a"].signals.colluding_peers
    assert "coll-a" in det.flagged_agents["coll-b"].signals.colluding_peers


def test_pure_collusion_below_divergence_threshold_is_order_independent():
    for order in (("coll-a", "coll-b"), ("coll-b", "coll-a")):
        det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=6))
        # 3 wrong out of 6 = 0.50 (< 0.55 divergence, >= 0.50 collusion)
        for i in range(6):
            good = _h(f"ev-{i}")
            vote = "REJECT" if i < 3 else "CONFIRM"
            round_obs = [
                AgentObservation(
                    alert_id=f"ALT-{i}",
                    round_index=i,
                    agent_id=peer,
                    vote=vote,
                    evidence_digest=good,
                    expected_evidence_digest=good,
                    consensus_outcome="CONFIRM",
                    response_time_ms=100.0,
                    submitted_at=1000.0 + i,
                )
                for peer in order
            ]
            det.observe_round(round_obs)
        assert "coll-a" in det.flagged_agents
        assert "coll-b" in det.flagged_agents
        assert det.flagged_agents["coll-a"].signals.colluding_peers == ["coll-b"]
        assert det.flagged_agents["coll-b"].signals.colluding_peers == ["coll-a"]


def test_abstain_votes_not_treated_as_wrong_or_collusion():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5))
    for i in range(6):
        good = _h(f"ev-{i}")
        round_obs = [
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id=peer,
                vote="ABSTAIN",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=100.0,
                submitted_at=1000.0 + i,
            )
            for peer in ("abstain-a", "abstain-b")
        ]
        assert det.observe_round(round_obs) == []
    assert det.flagged_agents == {}


def test_duplicate_alert_replay_is_ignored():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5))
    obs = AgentObservation(
        alert_id="ALT-DUP",
        round_index=0,
        agent_id="replayed-agent",
        vote="REJECT",
        evidence_digest=_h("fake"),
        expected_evidence_digest=_h("good"),
        consensus_outcome="CONFIRM",
        response_time_ms=1500.0,
        submitted_at=1000.0,
    )
    for _ in range(6):
        assert det.observe(obs) is None
    assert "replayed-agent" not in det.flagged_agents


def test_sliding_window_evicts_old_honest_rounds_on_delayed_attack():
    det = ByzantineAgentDetector(DetectorConfig(window_size=12, min_alerts_before_flag=5))
    # 12 honest rounds first
    for i in range(12):
        good = _h(f"ev-{i}")
        assert det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="sleeper",
                vote="CONFIRM",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=95.0,
                submitted_at=1000.0 + i,
            )
        ) is None

    # Turns Byzantine liar starting at round 12
    flag = None
    for i in range(12, 22):
        good = _h(f"ev-{i}")
        flag = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="sleeper",
                vote="REJECT",
                evidence_digest=_h(f"forged-{i}"),
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=95.0,
                submitted_at=1000.0 + i,
            )
        )
        if flag:
            break
    assert flag is not None
    assert flag.alerts_observed <= 19


def test_invalid_detector_config_rejected():
    with pytest.raises(ValueError):
        DetectorConfig(window_size=4, min_alerts_before_flag=6)
    with pytest.raises(ValueError):
        DetectorConfig(honest_error_tolerance=0.60, divergence_threshold=0.55)
    with pytest.raises(ValueError):
        DetectorConfig(timing_delay_limit_ms=0.0)


def test_custom_divergence_threshold_does_not_escalate_timing_to_critical():
    det = ByzantineAgentDetector(
        DetectorConfig(min_alerts_before_flag=5, divergence_threshold=0.80, timing_delay_limit_ms=800.0)
    )
    flag = None
    # 3 wrong out of 5 = 0.60 (< 0.80 custom divergence), 5/5 late -> timing-only WARNING/SP08
    for i in range(5):
        good = _h(f"ev-{i}")
        flag = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="slow-noisy",
                vote="REJECT" if i < 3 else "CONFIRM",
                evidence_digest=good,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=1200.0,
                submitted_at=1000.0 + i,
            )
        )
    assert flag is not None
    assert flag.severity == "WARNING"
    assert flag.recommended_action.target_subproject == "SP08"


def test_full_simulation_zero_false_positives_and_all_byzantine_caught():
    res = run_simulation(num_alerts=20, seed=42)
    assert res["false_positives"] == []
    assert res["missed_byzantine"] == []
    for byz in ("byz-liar", "byz-staller", "byz-colluder-a", "byz-colluder-b"):
        assert res["flagged"][byz].alerts_observed <= 7
    assert "byz-colluder-b" in res["flagged"]["byz-colluder-a"].signals.colluding_peers
    assert "byz-colluder-a" in res["flagged"]["byz-colluder-b"].signals.colluding_peers
