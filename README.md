# SP32: Byzantine Agent Detection [WP7, EXT]

Sub-project repository for SP32 (Byzantine agent detection) in the AgentChain-Sec Master capstone (HCMUTE, 2026-2027).

- Student: Nguyen Phuong Anh Tu (`2611328`, Class `KMT26A`)
- GitHub: `8syncdev`
- Supervisor: Dr. Huynh Xuan Phung

This public repository holds the Week 1 (M1) design document, frozen JSON schemas, Python detector skeleton, unit tests, and simulation demo while waiting for collaborator access to the private course repository (`phunghx/BlockChain`). Once access is granted, the same component will be submitted via branch `sp32-nguyen-phuong-anh-tu`.

## Layout

- `docs/design.md`: threat model, signal formulas, honest-but-wrong guard, severity table, and 5-week plan.
- `docs/weekly_report_w1.md`: Week 1 progress report.
- `schemas/`: frozen JSON Schema Draft 2020-12 files (`agent_observation`, `byzantine_flag`, `detector_config`).
- `src/sp32_detector/`: core models, behavioral signals, sliding-window detector (`observe` and `observe_round`), SP08/SP20 adapter, and CLI simulation demo.
- `tests/`: schema validation tests and behavioral tests covering detection latency, honest-but-wrong false-positive control, `ABSTAIN`, duplicate replay suppression, and config invariants.
- `.github/workflows/ci.yml`: automated GitHub Actions check running `pytest` and the simulation demo.

## Running locally

```bash
python -m pip install -e ".[dev]"
pytest -v
python -m sp32_detector.demo
```
