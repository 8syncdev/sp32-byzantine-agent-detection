"""Deterministic simulation demo measuring detection latency and false positives."""
from __future__ import annotations

import hashlib
import random

from .detector import ByzantineAgentDetector
from .models import AgentObservation, DetectorConfig


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def run_simulation(num_alerts: int = 20, seed: int = 42) -> dict:
    rng = random.Random(seed)
    detector = ByzantineAgentDetector(DetectorConfig())
    roles = {
        "honest-1": "honest",
        "honest-2": "honest",
        "honest-3": "honest",
        "honest-4": "honest",
        "honest-noisy": "honest_but_wrong",
        "byz-liar": "byzantine_liar",
        "byz-staller": "byzantine_staller",
        "byz-colluder-a": "byzantine_colluder",
        "byz-colluder-b": "byzantine_colluder",
    }

    # Fixed 15% isolated error rounds for honest-noisy (3 out of 20 rounds)
    noisy_error_rounds = {2, 9, 16}

    for r in range(num_alerts):
        alert_id = f"ALT-{r + 1:03d}"
        truth = "CONFIRM" if r % 2 == 0 else "REJECT"
        wrong = "REJECT" if truth == "CONFIRM" else "CONFIRM"
        expected_digest = _sha256(f"evidence:{alert_id}")
        forged_digest = _sha256(f"forged:{alert_id}")

        round_obs: list[AgentObservation] = []
        for agent_id, role in roles.items():
            vote = truth
            ev_digest = expected_digest
            delay_ms = round(rng.uniform(45.0, 160.0), 1)

            if role == "honest_but_wrong" and r in noisy_error_rounds:
                vote = wrong
            elif role == "byzantine_liar":
                if r % 6 != 5:
                    vote = wrong
                    ev_digest = forged_digest
            elif role == "byzantine_staller":
                if r % 5 != 4:
                    delay_ms = round(rng.uniform(1100.0, 1550.0), 1)
            elif role == "byzantine_colluder":
                if r % 4 != 3:
                    vote = wrong

            round_obs.append(
                AgentObservation(
                    alert_id=alert_id,
                    round_index=r,
                    agent_id=agent_id,
                    vote=vote,
                    evidence_digest=ev_digest,
                    expected_evidence_digest=expected_digest,
                    consensus_outcome=truth,
                    response_time_ms=delay_ms,
                    submitted_at=1797000000.0 + r * 2.0 + delay_ms / 1000.0,
                )
            )
        detector.observe_round(round_obs)

    honest_ids = [aid for aid, role in roles.items() if role.startswith("honest")]
    byz_ids = [aid for aid, role in roles.items() if role.startswith("byzantine")]
    false_positives = [aid for aid in honest_ids if aid in detector.flagged_agents]
    missed_byz = [aid for aid in byz_ids if aid not in detector.flagged_agents]

    return {
        "num_alerts": num_alerts,
        "seed": seed,
        "roles": roles,
        "flagged": detector.flagged_agents,
        "false_positives": false_positives,
        "missed_byzantine": missed_byz,
    }


def main() -> None:
    res = run_simulation()
    print(f"SP32 Simulation ({res['num_alerts']} alerts, seed={res['seed']})")
    print("AGENT            | ROLE               | FLAGGED | LATENCY (alerts) | SEVERITY | TARGET")
    for aid, role in res["roles"].items():
        flag = res["flagged"].get(aid)
        if flag:
            print(
                f"{aid:<16} | {role:<18} | {'YES':<7} | {flag.alerts_observed:<16} | "
                f"{flag.severity:<8} | {flag.recommended_action.target_subproject}"
            )
        else:
            print(f"{aid:<16} | {role:<18} | {'NO':<7} | {'-':<16} | {'-':<8} | -")
    print(
        f"False positives on honest/honest-but-wrong: {len(res['false_positives'])} | "
        f"Missed Byzantine: {len(res['missed_byzantine'])}"
    )


if __name__ == "__main__":
    main()
