# SP32 Design Document: Byzantine Agent Detection (WP7, EXT)

Author: Nguyen Phuong Anh Tu (Student ID: 2611328, Class: KMT26A, HCMUTE)  
GitHub: `8syncdev`  
Course: Blockchain Applications (Master 2026-2027), Capstone: AgentChain-Sec

## 1. Scope and goal

SP32 monitors agent voting behavior on the AgentChain-Sec consortium ledger and flags compromised or Byzantine agents before they distort alert consensus. When SP32 raises a flag, it produces an action payload for SP08 (reputation penalty) or SP20 (slashing proposal).

Two constraints govern the detector:
1. Flag a planted Byzantine agent within a bounded number of alerts (`n` alerts in a sliding window).
2. Do not flag an honest-but-wrong agent that occasionally misclassifies an alert while citing valid evidence and responding on time.

Trust assumption: comparing an agent's vote against finalized `consensus_outcome` assumes the QBFT consensus layer remains within its safety bound (`f < floor((n - 1) / 3)`, or `n >= 3f + 1`). If Byzantine validators exceed `f`, finalized consensus can no longer serve as ground truth.

## 2. Threat model and signal formulas

SP32 evaluates three signals over a per-agent sliding window `W` of size `|W| <= window_size` (default `12`), starting once `|W| >= min_alerts_before_flag` (default `5`):

1. Vote-versus-evidence divergence:
   - `vote_div = |{o in W : o.vote != "ABSTAIN" and o.vote != o.consensus_outcome}| / |W|`
   - `ev_mismatch = |{o in W : o.evidence_digest != o.expected_evidence_digest}| / |W|`
   - `ABSTAIN` is excluded from active wrong votes in v1.0.0 so abstention is not confused with adversarial voting. Abstention-rate liveness monitoring is planned for Week 2.
   - An honest-but-wrong agent can disagree with consensus on occasional noisy alerts while keeping `ev_mismatch = 0`. A Byzantine liar crosses `divergence_threshold = 0.55` or `evidence_mismatch_threshold = 0.30`.

2. Timing anomaly:
   - `timing_ratio = |{o in W : o.response_time_ms > timing_delay_limit_ms}| / |W|` (default limit `800 ms`).
   - Isolated jitter stays below `timing_anomaly_ratio_threshold = 0.60`, while a stalling agent crosses it at `min_alerts_before_flag` (5) rounds.

3. Pairwise collusion:
   - For two agents `a` and `b` sharing `S = alert_ids(W_a) intersect alert_ids(W_b)` with `|S| >= min_alerts_before_flag`:
     `coll_score(a, b) = |{id in S : vote_a != "ABSTAIN" and vote_a == vote_b and vote_a != consensus_outcome}| / |S|`
   - `observe_round()` ingests every agent's observation for a finalized alert round before evaluating the round, so collusion attribution is symmetric (`b in peers(a)` and `a in peers(b)`) and independent of arrival order.

Duplicate replay protection: `(agent_id, alert_id)` duplicates are suppressed in `_record()` so replayed messages cannot inflate window counts. Conflicting votes for the same `alert_id` (explicit equivocation detection) will be added in Week 2.

## 3. False-positive control and severity mapping

To keep honest-but-wrong agents unflagged:
- SP32 never flags an agent with fewer than `min_alerts_before_flag` unique observations.
- If `vote_div <= honest_error_tolerance` (default `0.25`), `ev_mismatch == 0.0`, and `timing_ratio < timing_anomaly_ratio_threshold`, SP32 returns `None`.
- `DetectorConfig.__post_init__` enforces `window_size >= min_alerts_before_flag >= 3` and `honest_error_tolerance < divergence_threshold`.

Severity and downstream routing (`slashing_adapter.py`):

| Condition | Severity | Target | Action | Reputation Delta | Slash Fraction |
|---|---|---|---|---:|---:|
| `ev_mismatch >= 0.30` OR collusion `>= 0.50` OR `vote_div >= max(0.70, divergence_threshold + 0.15)` | `CRITICAL` | `SP20` | `SLASH_PROPOSAL` | `-35.0` | `0.25` |
| `vote_div >= divergence_threshold` (without forged evidence or collusion) | `HIGH` | `SP20` | `SLASH_PROPOSAL` | `-20.0` | `0.10` |
| Timing anomaly only (`timing_ratio >= 0.60`) | `WARNING` | `SP08` | `REPUTATION_PENALTY` | `-10.0` | `0.00` |

## 4. Frozen interfaces (Week 1, M1)

Three JSON Schema Draft 2020-12 files live in `schemas/` (`schema_version = "1.0.0"`):
- `schemas/agent_observation.schema.json`: input stream from SP02/SP05/SP11/SP37 (`vote_confidence` is an optional field reserved for Week 2 confidence-weighted calibration).
- `schemas/byzantine_flag.schema.json`: output flag for SP08 and SP20.
- `schemas/detector_config.schema.json`: threshold and false-positive settings.

Once collaborator access to `phunghx/BlockChain` is granted, these schemas will be checked against and updated to match the shared framework definitions in the handbook on branch `sp32-nguyen-phuong-anh-tu`.

## 5. Five-week plan

- Week 1 (M1, by 15/12): Design doc, frozen JSON schemas, Python detector skeleton with symmetric round evaluation, unit tests, deterministic latency demo, green CI.
- Week 2 (by 22/12): Sync with `phunghx/BlockChain` (`labs/week06` and handbook), add equivocation and abstention-rate signals, calibrate thresholds under on-off attacks and late-joining agents.
- Week 3 (M2, by 29/12): Run SP32 MVP on the shared testbed stream (SP37) and verify WP7 integration with SP08/SP20.
- Week 4 (M3, by 05/01): Run adversarial and failure benchmarks with SP38, measure false-positive rate and detection latency distributions under load.
- Week 5 (M4, by 12/01): Deliver final demo artifacts, short paper, and presentation slides.
