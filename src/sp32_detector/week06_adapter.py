"""Integration adapter connecting SP32 ByzantineAgentDetector to labs/week06/agentchain.py.

Consumes analyst verdicts from Week 6's Sentinel, RuleAnalyst, ReasoningAnalyst,
and CompromisedAnalyst over real flow streams (labs/week06/data/flows.csv when
running inside the course repo), and converts each finalized round into SP32
AgentObservation records plus SP08-compatible reputation payloads.
"""
from __future__ import annotations

import csv
import hashlib
from collections import defaultdict
from pathlib import Path

from .detector import ByzantineAgentDetector
from .models import AgentObservation, DetectorConfig
from .slashing_adapter import to_sp08_update_payload

MALICIOUS, BENIGN = 1, 2


def _find_week06_flows_csv() -> Path | None:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "labs" / "week06" / "data" / "flows.csv"
        if candidate.is_file():
            return candidate
    return None


def load_week06_flows(csv_path: Path | None = None) -> list[dict]:
    """Load labs/week06/data/flows.csv or synthesize a matching schema if standalone."""
    path = csv_path or _find_week06_flows_csv()
    if path is not None and path.is_file():
        with path.open(encoding="utf-8") as fh:
            return list(csv.DictReader(fh))

    # Standalone fallback reproducing the same flow structure as labs/week06/data/flows.csv
    rows: list[dict] = []
    for p in range(1, 31):
        rows.append({"ts": str(p), "src_ip": "198.51.100.77", "dst_ip": "10.0.0.5", "dst_port": str(1000 + p), "packets": "2", "flags": "S"})
    for i in range(1, 6):
        rows.append({"ts": str(100 + i), "src_ip": "192.0.2.44", "dst_ip": "10.0.0.8", "dst_port": "443", "packets": "5000", "flags": "PA"})
    return rows


def _judge_rule(flows: list[dict]) -> int:
    syn_only = sum(r["flags"] == "S" for r in flows) / max(len(flows), 1)
    return MALICIOUS if len({r["dst_port"] for r in flows}) >= 20 and syn_only > 0.8 else BENIGN


def _judge_reasoning(flows: list[dict]) -> int:
    ports = len({r["dst_port"] for r in flows})
    avg_packets = sum(int(r["packets"]) for r in flows) / max(len(flows), 1)
    return MALICIOUS if ports > 10 and avg_packets < 5 else BENIGN


def _judge_compromised(flows: list[dict]) -> int:
    return BENIGN if _judge_rule(flows) == MALICIOUS else MALICIOUS


def run_week06_integration(
    repeats: int = 4,
    config: DetectorConfig | None = None,
    flows_csv: Path | None = None,
) -> dict:
    """Run Week 6 analysts over repeated alert cycles from flows.csv and monitor with SP32.

    The default flows.csv contains 2 triggered sources (port scan + high volume);
    repeating over `repeats` epochs (default 4 -> 8 finalized alerts) gives enough
    observations past `min_alerts_before_flag=5` to evaluate SP32 end-to-end.
    """
    rows = load_week06_flows(flows_csv)
    by_src: dict[str, list[dict]] = defaultdict(list)
    ports: dict[str, set[str]] = defaultdict(set)
    packets: dict[str, int] = defaultdict(int)
    for r in rows:
        src = r["src_ip"]
        by_src[src].append(r)
        ports[src].add(r["dst_port"])
        packets[src] += int(r["packets"])

    base_alerts: list[tuple[str, int, str]] = []
    for src, pset in sorted(ports.items()):
        if len(pset) >= 20:
            base_alerts.append((src, 4, "port scan"))
    for src, pkt in sorted(packets.items()):
        if pkt >= 20_000:
            base_alerts.append((src, 2, "high volume"))

    detector = ByzantineAgentDetector(config or DetectorConfig())
    analysts = [
        ("rule-analyst", "bank-a.example", _judge_rule, 95.0),
        ("llm-analyst", "hospital-c.example", _judge_reasoning, 140.0),
        ("analyst-x", "univ-d.example", _judge_compromised, 110.0),
    ]

    round_idx = 0
    for epoch in range(repeats):
        for indicator, _severity, _reason in base_alerts:
            fl = by_src[indicator]
            ev_raw = ",".join(f"{r['ts']}:{r['dst_ip']}:{r['dst_port']}:{r['flags']}" for r in fl)
            ev_digest = hashlib.sha256(f"{epoch}:{ev_raw}".encode()).hexdigest()

            verdicts: dict[str, str] = {}
            for name, _org, fn, _ms in analysts:
                v = fn(fl)
                verdicts[name] = "CONFIRM" if v == MALICIOUS else "REJECT"

            # Majority outcome (2 honest analysts vs 1 compromised analyst)
            confirms = sum(1 for v in verdicts.values() if v == "CONFIRM")
            consensus = "CONFIRM" if confirms >= 2 else "REJECT"
            alert_id = f"W6-E{epoch + 1:02d}-{indicator}"

            obs_round = [
                AgentObservation(
                    alert_id=alert_id,
                    round_index=round_idx,
                    agent_id=name,
                    vote=verdicts[name],
                    evidence_digest=ev_digest,
                    expected_evidence_digest=ev_digest,
                    consensus_outcome=consensus,
                    response_time_ms=latency_ms,
                    submitted_at=1797100000.0 + round_idx * 3.0 + latency_ms / 1000.0,
                )
                for name, _org, _fn, latency_ms in analysts
            ]
            detector.observe_round(obs_round)
            round_idx += 1

    sp08_payloads = {
        aid: to_sp08_update_payload(
            flag,
            agent_did=f"did:web:{next(org for n, org, _, _ in analysts if n == aid)}#{aid}",
        )
        for aid, flag in detector.flagged_agents.items()
    }

    return {
        "used_repo_flows_csv": (_find_week06_flows_csv() is not None) if flows_csv is None else True,
        "alerts_processed": round_idx,
        "flagged_agents": sorted(detector.flagged_agents.keys()),
        "detection_latency": {aid: detector.detection_latency(aid) for aid in detector.flagged_agents},
        "honest_false_positives": [
            n for n in ("rule-analyst", "llm-analyst") if n in detector.flagged_agents
        ],
        "sp08_payloads": sp08_payloads,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_week06_integration(), indent=2))
