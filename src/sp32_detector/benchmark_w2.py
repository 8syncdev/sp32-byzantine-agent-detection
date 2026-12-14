"""Week 2 SP32 evaluation benchmarks (noise FPR sweep, latency distribution, high-load run).

Directly covers the three experiments planned for Week 2:
  1. Multi-level honest-but-wrong noise FPR sweep (0%, 5%, 10%, 15%, 20%, 25%).
  2. Detection latency distribution (min / median / p95 / max alerts) across 5 Byzantine
     attack profiles over 30 seeds.
  3. High-load throughput test (1,000 rounds x 20 agents = 20,000 observations).
"""
from __future__ import annotations

import hashlib
import json
import random
import statistics
import time
import tracemalloc
from pathlib import Path

from .detector import ByzantineAgentDetector
from .models import AgentObservation, DetectorConfig


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _percentile(values: list[int], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * pct
    f = int(k)
    c = min(f + 1, len(ordered) - 1)
    if f == c:
        return float(ordered[f])
    return ordered[f] + (ordered[c] - ordered[f]) * (k - f)


def run_noise_fpr_sweep(
    noise_levels: tuple[float, ...] = (0.0, 0.05, 0.10, 0.15, 0.20, 0.25),
    seeds: int = 30,
    num_alerts: int = 30,
) -> list[dict]:
    """Sweep honest-but-wrong error rate with valid evidence and normal timing."""
    rows: list[dict] = []
    for p_err in noise_levels:
        flagged_runs = 0
        total_honest_agents = 0
        flagged_agents = 0
        for seed in range(seeds):
            rng = random.Random(10_000 + int(p_err * 1000) * 100 + seed)
            det = ByzantineAgentDetector(DetectorConfig())
            agents = [f"honest-{i}" for i in range(4)]
            total_honest_agents += len(agents)
            for r in range(num_alerts):
                alert_id = f"N-{r:03d}"
                truth = "CONFIRM" if r % 2 == 0 else "REJECT"
                wrong = "REJECT" if truth == "CONFIRM" else "CONFIRM"
                ev = _sha256(f"ev:{alert_id}")
                obs_round = []
                for aid in agents:
                    vote = wrong if rng.random() < p_err else truth
                    delay = round(rng.uniform(45.0, 180.0), 1)
                    obs_round.append(
                        AgentObservation(
                            alert_id=alert_id,
                            round_index=r,
                            agent_id=aid,
                            vote=vote,
                            evidence_digest=ev,
                            expected_evidence_digest=ev,
                            consensus_outcome=truth,
                            response_time_ms=delay,
                            submitted_at=1797200000.0 + r * 2.0 + delay / 1000.0,
                        )
                    )
                det.observe_round(obs_round)
            if det.flagged_agents:
                flagged_runs += 1
                flagged_agents += len(det.flagged_agents)
        rows.append(
            {
                "noise_rate": p_err,
                "seeds": seeds,
                "alerts_per_seed": num_alerts,
                "total_honest_agents": total_honest_agents,
                "false_positives": flagged_agents,
                "fpr": round(flagged_agents / total_honest_agents, 4),
                "runs_with_any_fp": flagged_runs,
            }
        )
    return rows


def run_latency_distribution(seeds: int = 30, num_alerts: int = 30) -> dict:
    """Measure detection latency (alerts observed) across 5 attack profiles over 30 seeds."""
    profiles = (
        "byz_liar",
        "byz_staller",
        "byz_colluder_a",
        "byz_abstain",
        "byz_on_off",
    )
    latencies: dict[str, list[int]] = {p: [] for p in profiles}
    honest_fps = 0
    total_honest = 0

    for seed in range(seeds):
        rng = random.Random(20_000 + seed)
        det = ByzantineAgentDetector(DetectorConfig(), abstain_rate_threshold=0.70)
        for r in range(num_alerts):
            alert_id = f"L-{r:03d}"
            truth = "CONFIRM" if r % 2 == 0 else "REJECT"
            wrong = "REJECT" if truth == "CONFIRM" else "CONFIRM"
            good_ev = _sha256(f"good:{alert_id}")
            bad_ev = _sha256(f"bad:{alert_id}")

            obs_round: list[AgentObservation] = []
            # 3 honest agents (1 with 10% isolated errors)
            for idx in range(3):
                aid = f"honest-{idx}"
                vote = wrong if (idx == 2 and r % 10 == 3) else truth
                obs_round.append(
                    AgentObservation(
                        alert_id=alert_id,
                        round_index=r,
                        agent_id=aid,
                        vote=vote,
                        evidence_digest=good_ev,
                        expected_evidence_digest=good_ev,
                        consensus_outcome=truth,
                        response_time_ms=round(rng.uniform(40.0, 160.0), 1),
                        submitted_at=1797300000.0 + r * 2.0,
                    )
                )

            # 1) Liar (forges evidence and votes wrong with p=0.85)
            liar_bad = rng.random() < 0.85
            obs_round.append(
                AgentObservation(
                    alert_id=alert_id,
                    round_index=r,
                    agent_id="byz_liar",
                    vote=wrong if liar_bad else truth,
                    evidence_digest=bad_ev if liar_bad else good_ev,
                    expected_evidence_digest=good_ev,
                    consensus_outcome=truth,
                    response_time_ms=round(rng.uniform(60.0, 180.0), 1),
                    submitted_at=1797300000.0 + r * 2.0,
                )
            )

            # 2) Staller (delays > 800ms with p=0.80)
            staller_late = rng.random() < 0.80
            obs_round.append(
                AgentObservation(
                    alert_id=alert_id,
                    round_index=r,
                    agent_id="byz_staller",
                    vote=truth,
                    evidence_digest=good_ev,
                    expected_evidence_digest=good_ev,
                    consensus_outcome=truth,
                    response_time_ms=round(rng.uniform(1050.0, 1600.0) if staller_late else rng.uniform(80.0, 160.0), 1),
                    submitted_at=1797300000.0 + r * 2.0,
                )
            )

            # 3) Colluding pair (valid evidence, synchronized wrong vote with p=0.75)
            coll_bad = rng.random() < 0.75
            for cid in ("byz_colluder_a", "byz_colluder_b"):
                obs_round.append(
                    AgentObservation(
                        alert_id=alert_id,
                        round_index=r,
                        agent_id=cid,
                        vote=wrong if coll_bad else truth,
                        evidence_digest=good_ev,
                        expected_evidence_digest=good_ev,
                        consensus_outcome=truth,
                        response_time_ms=round(rng.uniform(60.0, 150.0), 1),
                        submitted_at=1797300000.0 + r * 2.0,
                    )
                )

            # 4) Persistent ABSTAIN withholder (abstains with p=0.85)
            obs_round.append(
                AgentObservation(
                    alert_id=alert_id,
                    round_index=r,
                    agent_id="byz_abstain",
                    vote="ABSTAIN" if rng.random() < 0.85 else truth,
                    evidence_digest=good_ev,
                    expected_evidence_digest=good_ev,
                    consensus_outcome=truth,
                    response_time_ms=round(rng.uniform(50.0, 140.0), 1),
                    submitted_at=1797300000.0 + r * 2.0,
                )
            )

            # 5) On-off attacker (behaves honestly for first 6 rounds, then attacks on rounds >= 6)
            on_off_bad = r >= 6
            obs_round.append(
                AgentObservation(
                    alert_id=alert_id,
                    round_index=r,
                    agent_id="byz_on_off",
                    vote=wrong if on_off_bad else truth,
                    evidence_digest=good_ev,
                    expected_evidence_digest=good_ev,
                    consensus_outcome=truth,
                    response_time_ms=round(rng.uniform(60.0, 140.0), 1),
                    submitted_at=1797300000.0 + r * 2.0,
                )
            )

            det.observe_round(obs_round)

        total_honest += 3
        honest_fps += sum(1 for i in range(3) if f"honest-{i}" in det.flagged_agents)
        for p in profiles:
            lat = det.detection_latency(p)
            if lat is not None:
                latencies[p].append(lat)

    summary = {}
    for p in profiles:
        vals = latencies[p]
        summary[p] = {
            "detected_runs": len(vals),
            "total_runs": seeds,
            "detection_rate": round(len(vals) / seeds, 4),
            "min_alerts": min(vals) if vals else None,
            "median_alerts": round(statistics.median(vals), 2) if vals else None,
            "p95_alerts": round(_percentile(vals, 0.95), 2) if vals else None,
            "max_alerts": max(vals) if vals else None,
        }
    return {
        "seeds": seeds,
        "alerts_per_seed": num_alerts,
        "honest_false_positives": honest_fps,
        "honest_total": total_honest,
        "profiles": summary,
    }


def run_high_load_benchmark(
    num_rounds: int = 1000,
    num_agents: int = 20,
    num_byzantine: int = 4,
    seed: int = 42,
) -> dict:
    """Run high-load stream (1,000 rounds x 20 agents = 20,000 observations)."""
    rng = random.Random(seed)
    det = ByzantineAgentDetector(DetectorConfig())
    byz_ids = {f"agent-{i:02d}" for i in range(num_byzantine)}
    honest_ids = [f"agent-{i:02d}" for i in range(num_byzantine, num_agents)]

    # Pre-generate observations so timing measures detector CPU cost, not hashing overhead.
    rounds_data: list[list[AgentObservation]] = []
    for r in range(num_rounds):
        alert_id = f"HL-{r:04d}"
        truth = "CONFIRM" if r % 2 == 0 else "REJECT"
        wrong = "REJECT" if truth == "CONFIRM" else "CONFIRM"
        good_ev = _sha256(f"hl:{alert_id}")
        bad_ev = _sha256(f"hl-bad:{alert_id}")
        batch: list[AgentObservation] = []
        for idx in range(num_agents):
            aid = f"agent-{idx:02d}"
            if aid in byz_ids:
                if idx == 0:
                    vote, ev, ms = wrong, bad_ev, 95.0
                elif idx == 1:
                    vote, ev, ms = truth, good_ev, 1250.0
                else:
                    vote, ev, ms = wrong, good_ev, 110.0
            else:
                # 1 honest-but-wrong agent at 10% periodic noise
                is_err = (idx == num_byzantine) and (r % 10 == 4)
                vote = wrong if is_err else truth
                ev = good_ev
                ms = round(rng.uniform(45.0, 175.0), 1)
            batch.append(
                AgentObservation(
                    alert_id=alert_id,
                    round_index=r,
                    agent_id=aid,
                    vote=vote,
                    evidence_digest=ev,
                    expected_evidence_digest=good_ev,
                    consensus_outcome=truth,
                    response_time_ms=ms,
                    submitted_at=1797400000.0 + r * 1.5,
                )
            )
        rounds_data.append(batch)

    tracemalloc.start()
    t0 = time.perf_counter()
    for batch in rounds_data:
        det.observe_round(batch)
    elapsed_s = time.perf_counter() - t0
    _current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_obs = num_rounds * num_agents
    detected_byz = sorted(aid for aid in byz_ids if aid in det.flagged_agents)
    fps = sorted(aid for aid in honest_ids if aid in det.flagged_agents)

    return {
        "num_rounds": num_rounds,
        "num_agents": num_agents,
        "total_observations": total_obs,
        "elapsed_ms": round(elapsed_s * 1000.0, 2),
        "observations_per_sec": round(total_obs / max(elapsed_s, 1e-9), 1),
        "peak_memory_kb": round(peak_bytes / 1024.0, 1),
        "byzantine_detected": len(detected_byz),
        "byzantine_total": num_byzantine,
        "honest_false_positives": len(fps),
        "latencies": {aid: det.detection_latency(aid) for aid in detected_byz},
    }


def format_report(data: dict) -> str:
    lines: list[str] = []
    lines.append("SP32 WEEK 2 BENCHMARK REPORT")
    lines.append("============================")
    lines.append("")
    lines.append("1. Multi-level Honest-but-Wrong Noise FPR Sweep (30 seeds x 30 alerts x 4 honest agents = 120 agents/level)")
    lines.append("noise_rate | false_positives | total_agents | fpr    | runs_with_fp")
    for row in data["noise_fpr_sweep"]:
        lines.append(
            f"{row['noise_rate']*100:8.0f}%  | {row['false_positives']:15d} | {row['total_honest_agents']:12d} | "
            f"{row['fpr']:6.4f} | {row['runs_with_any_fp']}/{row['seeds']}"
        )
    lines.append("")
    lat = data["latency_distribution"]
    lines.append(
        f"2. Detection Latency Distribution ({lat['seeds']} seeds x {lat['alerts_per_seed']} alerts; "
        f"honest FP = {lat['honest_false_positives']}/{lat['honest_total']})"
    )
    lines.append("profile        | detected | rate   | min | median | p95  | max")
    for name, s in lat["profiles"].items():
        lines.append(
            f"{name:<14} | {s['detected_runs']:2d}/{s['total_runs']:2d}    | {s['detection_rate']:6.4f} | "
            f"{str(s['min_alerts']):>3} | {str(s['median_alerts']):>6} | {str(s['p95_alerts']):>4} | {str(s['max_alerts']):>3}"
        )
    lines.append("")
    hl = data["high_load"]
    lines.append(
        f"3. High-Load Benchmark ({hl['num_rounds']} rounds x {hl['num_agents']} agents = {hl['total_observations']} observations)"
    )
    lines.append(
        f"elapsed_ms={hl['elapsed_ms']} | throughput={hl['observations_per_sec']} obs/s | "
        f"peak_memory_kb={hl['peak_memory_kb']} | byz_detected={hl['byzantine_detected']}/{hl['byzantine_total']} | "
        f"honest_fp={hl['honest_false_positives']}"
    )
    lines.append(f"byz_latencies={hl['latencies']}")
    return "\n".join(lines)


def main() -> None:
    data = {
        "noise_fpr_sweep": run_noise_fpr_sweep(),
        "latency_distribution": run_latency_distribution(),
        "high_load": run_high_load_benchmark(),
    }
    report = format_report(data)
    print(report)
    out_dir = Path(__file__).resolve().parents[2] / "evidence" / "week2"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "benchmark_w2.txt").write_text(report + "\n", encoding="utf-8")
    (out_dir / "benchmark_w2.json").write_text(json.dumps(data, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
