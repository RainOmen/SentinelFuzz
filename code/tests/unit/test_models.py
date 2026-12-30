"""Unit tests for SentinelFuzz data models and contracts."""

from pathlib import Path
from sentinelfuzz.models import (
    Candidate,
    ExecutionResult,
    Finding,
    FindingKind,
    InputMode,
    ScanStatus,
    TargetKind,
    TargetSpec,
    TestCase,
)
from sentinelfuzz.config import LimitsConfig


def test_target_spec_creation():
    limits = LimitsConfig(timeout_ms=1500, memory_mb=128)
    spec = TargetSpec(
        target_id="demo_target",
        kind=TargetKind.PYTHON_CLI,
        root=Path("/fake/root"),
        entrypoint=Path("/fake/root/main.py"),
        argv_template=["python", "{entrypoint}"],
        input_mode=InputMode.STDIN,
        limits=limits,
    )
    assert spec.target_id == "demo_target"
    assert spec.kind == TargetKind.PYTHON_CLI
    assert spec.limits.timeout_ms == 1500
    assert spec.limits.memory_mb == 128


def test_test_case_creation():
    payload = b"hello fuzz"
    case = TestCase(
        case_id="case-123",
        target_id="target-1",
        payload=payload,
        payload_sha256="abc123sha",
        payload_size=len(payload),
        creation_time=1000.0,
    )
    assert case.case_id == "case-123"
    assert case.payload == payload
    assert case.payload_size == 10


def test_execution_result_defaults():
    result = ExecutionResult(
        run_id="run-1",
        case_id="case-1",
        target_id="target-1",
        start_time=100.0,
        end_time=100.5,
        wall_ms=500.0,
        exit_code=0,
    )
    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.resource_limit_exceeded is False


def test_finding_creation():
    finding = Finding(
        finding_id="F-001",
        campaign_id="camp-1",
        target_id="target-1",
        kind=FindingKind.PYTHON_EXCEPTION,
        subtype="RecursionError",
        fingerprint_v1="deadbeef1234",
        first_seen=100.0,
        last_seen=100.0,
        occurrences=1,
    )
    assert finding.kind == FindingKind.PYTHON_EXCEPTION
    assert finding.subtype == "RecursionError"
