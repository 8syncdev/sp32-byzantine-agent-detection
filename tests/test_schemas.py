"""Schema conformance tests against frozen SP32 JSON Schema Draft 2020-12 files."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from sp32_detector import AgentObservation, ByzantineAgentDetector, DetectorConfig

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schemas"


def _load_validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def test_detector_config_schema_valid_and_rejects_bad():
    v = _load_validator("detector_config.schema.json")
    v.validate(DetectorConfig().to_dict())

    bad = DetectorConfig().to_dict()
    bad["window_size"] = 1  # below minimum 4
    with pytest.raises(ValidationError):
        v.validate(bad)


def test_agent_observation_schema_valid_and_rejects_bad():
    v = _load_validator("agent_observation.schema.json")
    digest = hashlib.sha256(b"alert-1").hexdigest()
    obs = AgentObservation(
        alert_id="ALT-001",
        round_index=0,
        agent_id="agent-1",
        vote="CONFIRM",
        evidence_digest=digest,
        expected_evidence_digest=digest,
        consensus_outcome="CONFIRM",
        response_time_ms=85.5,
        submitted_at=1797000001.0,
    )
    v.validate(obs.to_dict())

    bad = obs.to_dict()
    bad["evidence_digest"] = "not-a-sha256"
    with pytest.raises(ValidationError):
        v.validate(bad)


def test_byzantine_flag_schema_matches_emitted_output():
    v = _load_validator("byzantine_flag.schema.json")
    det = ByzantineAgentDetector()
    emitted = None
    for i in range(6):
        good = hashlib.sha256(f"good-{i}".encode()).hexdigest()
        forged = hashlib.sha256(f"forged-{i}".encode()).hexdigest()
        emitted = det.observe(
            AgentObservation(
                alert_id=f"ALT-{i}",
                round_index=i,
                agent_id="evil-1",
                vote="REJECT",
                evidence_digest=forged,
                expected_evidence_digest=good,
                consensus_outcome="CONFIRM",
                response_time_ms=110.0,
                submitted_at=1797000000.0 + i,
            )
        )
        if emitted:
            break
    assert emitted is not None
    v.validate(emitted.to_dict())
