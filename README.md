# SP32: Byzantine Agent Detection [WP7, EXT]

Sub-project `SP32` in the AgentChain-Sec course project (`phunghx/BlockChain`).
Monitors analyst voting rounds over a sliding window to detect Byzantine agents (vote-evidence divergence, forged evidence digests, equivocation, timing anomalies, pairwise collusion, and persistent `ABSTAIN` withholding) while guarding against false positives on honest-but-wrong agents.

## Project Structure

- `docs/design.md`: threat model, signals, thresholds, and integration contract with SP08/SP20.
- `schemas/`: frozen v1.0.0 JSON Schema Draft 2020-12 definitions (`agent_observation`, `detector_config`, `byzantine_flag`).
- `src/sp32_detector/`:
  - `models.py`, `signals.py`, `detector.py`, `slashing_adapter.py`: core detector and SP08/SP20 payload adapters.
  - `demo.py`: deterministic 20-alert baseline simulation.
  - `week06_adapter.py`: integration runner over `labs/week06/data/flows.csv` and Week 6 analyst roles.
  - `benchmark_w2.py`: Week 2 benchmarks (noise FPR sweep, latency distribution across 30 seeds, 20,000-observation load test).
- `tests/`: 23 automated unit, schema, Week 2 upgrade, and Week 6 integration tests.
- `reports/week2.md` & `evidence/week2/`: Week 2 progress report with hours table and reproducible run logs.

## Quick Start

```bash
cd subprojects/sp32-byzantine-agent-detection
pip install -e ".[dev]"
python -m pytest -v
python -m sp32_detector.demo
python -m sp32_detector.week06_adapter
python -m sp32_detector.benchmark_w2
```
