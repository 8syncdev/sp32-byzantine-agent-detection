# SP32: Byzantine Agent Detection [WP7, EXT]

Sub-project repository for **SP32 (Byzantine agent detection)** in the AgentChain-Sec Master capstone (HCMUTE, 2026-2027).

- Student: Nguyen Phuong Anh Tu (`2611328`, Class `KMT26A`)
- GitHub: `8syncdev`
- Supervisor: Dr. Huynh Xuan Phung

This public repository holds the Week 1 (M1) design document, frozen JSON schemas, Python detector skeleton, unit tests, and simulation demo while waiting for collaborator access to the private course repository (`phunghx/BlockChain`). Once access is granted, the same component will be submitted via branch `sp32-nguyen-phuong-anh-tu`.

## Layout

- `docs/design.md`: threat model, honest-but-wrong guard, frozen interface notes, and 5-week plan.
- `schemas/`: frozen JSON Schema Draft 2020-12 files (`agent_observation`, `byzantine_flag`, `detector_config`).
- `src/sp32_detector/`: core models, behavioral signal calculators, sliding-window detector, SP08/SP20 adapter, and CLI simulation demo.
- `tests/`: schema validation tests and behavioral detection tests (detection latency and false-positive control).
- `.github/workflows/ci.yml`: automated GitHub Actions check running `pytest` and the demo script.

## Running Locally

```bash
python -m pip install pytest jsonschema
PYTHONPATH=src pytest -v
PYTHONPATH=src python -m sp32_detector.demo
```
