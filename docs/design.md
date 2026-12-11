# SP32 Design Document: Byzantine Agent Detection (WP7, EXT)

Author: Nguyen Phuong Anh Tu (Student ID: 2611328, Class: KMT26A, HCMUTE)  
GitHub: `8syncdev`  
Course: Blockchain Applications (Master 2026-2027), Capstone: AgentChain-Sec

## 1. Scope and Goal

SP32 monitors agent voting behavior on the AgentChain-Sec consortium ledger and flags compromised or Byzantine agents before they distort alert consensus. When a flag is raised, SP32 emits a structured action payload targeting SP08 (reputation penalty) or SP20 (slashing proposal).

Two constraints guide the design:
1. A planted Byzantine agent should be flagged within a bounded number of alerts (`n` alerts in a sliding window).
2. An honest-but-wrong agent (one that occasionally misclassifies an alert while still citing valid evidence and responding within normal timing) must not be flagged.

## 2. Threat Model

SP32 tracks three observable signals over a per-agent sliding window (`window_size = 12`, `min_alerts_before_flag = 5`):

1. Vote-versus-evidence divergence:
   - Compares each agent's vote (`CONFIRM` or `REJECT`) against the finalized consensus outcome and checks whether the agent's reported `evidence_digest` matches the canonical `expected_evidence_digest`.
   - An honest-but-wrong agent may disagree with the majority occasionally (for example, 10% to 20% of rounds due to noisy local features), while keeping valid evidence digests. A Byzantine agent either votes against the consensus at a sustained high rate (`>= 0.55`) or submits forged/mismatched evidence digests (`>= 0.30`).

2. Timing anomaly:
   - Tracks the ratio of rounds in the current window where `response_time_ms` exceeds `timing_delay_limit_ms` (default `800 ms`).
   - Isolated network jitter stays well below the ratio threshold (`0.60`), while a stalling or withholding agent crosses it within 4 to 5 rounds.

3. Pairwise collusion:
   - Measures how often two agents cast identical wrong votes on the same alerts over the shared window.
   - If two agents repeatedly agree on wrong outcomes above `collusion_threshold = 0.50` across at least `min_alerts_before_flag` shared rounds, both receive a collusion signal and peer list in `ByzantineFlag.signals.colluding_peers`.

## 3. False-Positive Control (Honest-but-Wrong Guard)

To separate honest mistakes from Byzantine behavior:
- No agent is flagged before `min_alerts_before_flag` observations have accumulated.
- Vote disagreement alone below `divergence_threshold = 0.55` never triggers a flag when `evidence_mismatch_rate == 0`, timing is normal, and no collusion partner is present.
- Specifically, an agent whose error rate stays at or below `honest_error_tolerance = 0.25` with valid evidence is treated as noisy honest behavior and remains unflagged.

## 4. Frozen Interfaces (Week 1 - M1)

All schemas are frozen in `schemas/` (JSON Schema Draft 2020-12, `schema_version = "1.0.0"`):
- Input: `schemas/agent_observation.schema.json` (consumed from SP02/SP05/SP11/SP37 alert/vote stream).
- Output: `schemas/byzantine_flag.schema.json` (emitted to SP08 reputation service and SP20 slashing contract adapter).
- Configuration: `schemas/detector_config.schema.json`.

Once collaborator access to the private course repository `phunghx/BlockChain` is granted, these schemas will be aligned against the shared framework definitions in the handbook and opened as a PR on branch `sp32-nguyen-phuong-anh-tu`.

## 5. Five-Week Plan

- Week 1 (M1, by 15/12): Design doc, frozen JSON schemas, Python detector skeleton, unit tests, deterministic latency demo, green CI.
- Week 2 (by 22/12): Sync with `phunghx/BlockChain` shared schemas (`labs/week06` and handbook), calibrate thresholds across mixed noise levels, expand unit tests for edge cases (late joins, intermittent attacks).
- Week 3 (M2, by 29/12): Run SP32 MVP against the shared testbed stream (SP37) and verify WP7 integration with SP08/SP20 adapters.
- Week 4 (M3, by 05/01): Run failure and adversarial attack benchmarks with SP38, measure ROC / false-positive rate and detection latency distributions under load.
- Week 5 (M4, by 12/01): Finalize end-to-end demo artifacts, short paper, and presentation slides.
