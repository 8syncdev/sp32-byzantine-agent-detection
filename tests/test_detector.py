"""Behavioral unit tests for SP32 ByzantineAgentDetector."""
from __future__ import annotations

import hashlib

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
    # 20% honest errors (4 of 20 rounds), valid evidence, normal response latency
    wrong_rounds = {1, 6, 12, 18}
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


def test_colluding_pair_detected_with_peer_attribution():
    det = ByzantineAgentDetector(DetectorConfig(min_alerts_before_flag=5))
    for i in range(7):
        good = _h(f"ev-{i}")
        for peer in ("coll-a", "coll-b"):
            det.observe(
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
            )
    assert "coll-a" in det.flagged_agents
    assert "coll-b" in det.flagged_agents
    assert "coll-a" in det.flagged_agents["coll-b"].signals.colluding_peers


def test_full_simulation_zero_false_positives_and_all_byzantine_caught():
    res = run_simulation(num_alerts=20, seed=42)
    assert res["false_positives"] == []
    assert res["missed_byzantine"] == []
    for byz in ("byz-liar", "byz-staller", "byz-colluder-a", "byz-colluder-b"):
        assert res["flagged"][byz].alerts_observed <= 7
