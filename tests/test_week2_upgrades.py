"""Week 2 tests: equivocation, ABSTAIN withholding, on-off attack, late joiners,
SP08 payload conformance, and Week 6 agentchain integration.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from sp32_detector import (
    AgentObservation,
    ByzantineAgentDetector,
    DetectorConfig,
    to_sp08_update_payload,
)
from sp32_detector.benchmark_w2 import run_high_load_benchmark, run_noise_fpr_sweep
from sp32_detector.week06_adapter import run_week06_integration

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schemas"


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _obs(
    alert_id: str,
    round_index: int,
    agent_id: str,
    vote: str,
    consensus: str = "CONFIRM",
    ev_seed: str | None = None,
    expected_seed: str | None = None,
    delay_ms: float = 90.0,
) -> AgentObservation:
    exp = _h(expected_seed or f"ev:{alert_id}")
    ev = _h(ev_seed) if ev_seed is not None else exp
    return AgentObservation(
        alert_id=alert_id,
        round_index=round_index,
        agent_id=agent_id,
        vote=vote,
        evidence_digest=ev,
        expected_evidence_digest=exp,
        consensus_outcome=consensus,
        response_time_ms=delay_ms,
        submitted_at=1797500000.0 + round_index * 2.0,
    )


def test_equivocation_conflicting_vote_flags_immediately_and_matches_schema():
    det = ByzantineAgentDetector()
    first = _obs("ALT-EQ-1", 0, "equiv-1", "CONFIRM")
    second = _obs("ALT-EQ-1", 0, "equiv-1", "REJECT")

    assert det.observe(first) is None
    flag = det.observe(second)
    assert flag is not None
    assert flag.severity == "CRITICAL"
    assert flag.recommended_action.target_subproject == "SP20"
    assert flag.recommended_action.action_type == "SLASH_PROPOSAL"
    assert flag.alerts_observed == 1
    assert len(det.equivocation_proofs["equiv-1"]) == 1

    # Must still conform strictly to frozen v1.0.0 ByzantineFlag schema
    schema = json.loads((SCHEMA_DIR / "byzantine_flag.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(flag.to_dict())


def test_identical_duplicate_is_ignored_not_equivocation():
    det = ByzantineAgentDetector()
    obs = _obs("ALT-DUP-1", 0, "honest-dup", "CONFIRM")
    assert det.observe(obs) is None
    assert det.observe(obs) is None
    assert "honest-dup" not in det.flagged_agents
    assert "honest-dup" not in det.equivocation_proofs


def test_persistent_abstain_withholding_flagged_while_occasional_abstain_is_safe():
    det = ByzantineAgentDetector(DetectorConfig(), abstain_rate_threshold=0.70)
    for r in range(8):
        obs_round = [
            # Occasional honest abstainer: 2 out of 8 (25%) -> safe
            _obs(f"ALT-A-{r}", r, "honest-abstainer", "ABSTAIN" if r in (1, 5) else "CONFIRM"),
            # Persistent withholder: 7 out of 8 (87.5%) -> flagged
            _obs(f"ALT-A-{r}", r, "byz-withholder", "CONFIRM" if r == 0 else "ABSTAIN"),
        ]
        det.observe_round(obs_round)

    assert "honest-abstainer" not in det.flagged_agents
    assert "byz-withholder" in det.flagged_agents
    flag = det.flagged_agents["byz-withholder"]
    assert flag.severity == "WARNING"
    assert flag.recommended_action.target_subproject == "SP08"
    assert "abstain_withholding=" in flag.summary

    schema = json.loads((SCHEMA_DIR / "byzantine_flag.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(flag.to_dict())


def test_on_off_attacker_caught_after_switching_to_malicious_phase():
    det = ByzantineAgentDetector(DetectorConfig(window_size=10, min_alerts_before_flag=5))
    # Honest warm-up for 6 rounds
    for r in range(6):
        assert det.observe(_obs(f"ALT-OO-{r}", r, "on-off-1", "CONFIRM")) is None
    assert "on-off-1" not in det.flagged_agents

    # Switches to malicious from round 6 onward -> sliding window catches it
    for r in range(6, 16):
        det.observe(_obs(f"ALT-OO-{r}", r, "on-off-1", "REJECT"))

    assert "on-off-1" in det.flagged_agents
    lat = det.detection_latency("on-off-1")
    assert lat is not None and 10 <= lat <= 15


def test_late_joiner_honest_not_flagged_and_late_joiner_byzantine_caught():
    det = ByzantineAgentDetector()
    for r in range(10):
        det.observe(_obs(f"ALT-LJ-{r}", r, "veteran-honest", "CONFIRM"))
    for r in range(10, 18):
        det.observe_round(
            [
                _obs(f"ALT-LJ-{r}", r, "veteran-honest", "CONFIRM"),
                _obs(f"ALT-LJ-{r}", r, "late-honest", "REJECT" if r == 12 else "CONFIRM"),
                _obs(f"ALT-LJ-{r}", r, "late-byz", "REJECT", ev_seed=f"forged:{r}"),
            ]
        )

    assert "veteran-honest" not in det.flagged_agents
    assert "late-honest" not in det.flagged_agents
    assert "late-byz" in det.flagged_agents
    assert det.detection_latency("late-byz") == 5


def test_sp08_update_payload_conforms_to_shared_convention():
    det = ByzantineAgentDetector()
    flag = None
    for r in range(5):
        flag = det.observe(_obs(f"ALT-SP08-{r}", r, "analyst-x", "REJECT", ev_seed=f"bad:{r}"))
    assert flag is not None

    payload = to_sp08_update_payload(flag, agent_did="did:web:univ-d.example#analyst-x")
    assert payload["agent_did"] == "did:web:univ-d.example#analyst-x"
    assert payload["outcome"] == "ByzantineVote"
    assert payload["outcome_index"] == 2
    assert -10000 <= payload["delta_bp"] < 0
    assert payload["ref"].startswith("0x") and len(payload["ref"]) == 66


def test_week06_agentchain_integration_flags_compromised_analyst_only():
    res = run_week06_integration(repeats=4)
    assert res["alerts_processed"] >= 6
    assert res["flagged_agents"] == ["analyst-x"]
    assert res["honest_false_positives"] == []
    assert res["detection_latency"]["analyst-x"] == 5
    assert "analyst-x" in res["sp08_payloads"]
    assert res["sp08_payloads"]["analyst-x"]["outcome"] == "ByzantineVote"


def test_benchmark_runners_fast_sanity():
    sweep = run_noise_fpr_sweep(noise_levels=(0.0, 0.15), seeds=3, num_alerts=15)
    assert sweep[0]["false_positives"] == 0
    hl = run_high_load_benchmark(num_rounds=100, num_agents=10, num_byzantine=2, seed=7)
    assert hl["byzantine_detected"] == 2
    assert hl["honest_false_positives"] == 0
