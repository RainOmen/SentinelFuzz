"""Unit tests for triage and deduplication."""

from pathlib import Path
from sentinelfuzz.detector import Detection
from sentinelfuzz.models import ExecutionResult, FindingKind, TargetKind, TargetSpec, TestCase
from sentinelfuzz.triage import TriageManager, compute_fingerprint


def test_triage_deduplication():
    manager = TriageManager()
    spec = TargetSpec(
        target_id="target_x",
        kind=TargetKind.PYTHON_CLI,
        root=Path("/"),
        entrypoint=Path("/app.py"),
        argv_template=["python", "{entrypoint}"],
    )
    case1 = TestCase(
        case_id="c1",
        target_id="target_x",
        payload=b"bad1",
        payload_sha256="h1",
        payload_size=4,
        creation_time=0.0,
    )
    case2 = TestCase(
        case_id="c2",
        target_id="target_x",
        payload=b"bad2",
        payload_sha256="h2",
        payload_size=4,
        creation_time=1.0,
    )
    res1 = ExecutionResult(
        run_id="r1",
        case_id="c1",
        target_id="target_x",
        start_time=0.0,
        end_time=0.1,
        wall_ms=100.0,
        exit_code=1,
    )
    res2 = ExecutionResult(
        run_id="r2",
        case_id="c2",
        target_id="target_x",
        start_time=1.0,
        end_time=1.1,
        wall_ms=100.0,
        exit_code=1,
    )
    det = Detection(
        kind=FindingKind.PYTHON_EXCEPTION,
        subtype="KeyError",
        normalized_stack="app.py:func",
    )

    f1 = manager.triage_result("camp_1", spec, case1, res1, det)
    assert f1 is not None
    assert f1.occurrences == 1

    f2 = manager.triage_result("camp_1", spec, case2, res2, det)
    assert f2 is not None
    assert f2.finding_id == f1.finding_id
    assert f2.occurrences == 2
    assert len(manager.get_all_findings()) == 1
