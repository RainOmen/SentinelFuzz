"""Unit tests for detector classification and CWE mapping."""

from sentinelfuzz.detector import classify_result
from sentinelfuzz.models import ExecutionResult, FindingKind


def test_classify_sanitizer():
    result = ExecutionResult(
        run_id="r1",
        case_id="c1",
        target_id="t1",
        start_time=0.0,
        end_time=0.1,
        wall_ms=100.0,
        stderr="==123==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x123",
        exit_code=1,
    )
    det = classify_result(result)
    assert det.kind == FindingKind.SANITIZER_FINDING
    assert det.subtype == "stack-buffer-overflow"
    assert "CWE-121" in det.cwe_candidates


def test_classify_python_recursion():
    result = ExecutionResult(
        run_id="r2",
        case_id="c2",
        target_id="t2",
        start_time=0.0,
        end_time=0.1,
        wall_ms=100.0,
        stderr="Traceback (most recent call last):\n  File 'rec.py', line 5\nRecursionError: max recursion",
        exit_code=1,
    )
    det = classify_result(result)
    assert det.kind == FindingKind.PYTHON_EXCEPTION
    assert det.subtype == "RecursionError"
    assert "CWE-674" in det.cwe_candidates


def test_classify_hang():
    result = ExecutionResult(
        run_id="r3",
        case_id="c3",
        target_id="t3",
        start_time=0.0,
        end_time=2.0,
        wall_ms=2000.0,
        timed_out=True,
    )
    det = classify_result(result)
    assert det.kind == FindingKind.HANG
    assert "CWE-400" in det.cwe_candidates


def test_classify_nonzero_not_cve():
    result = ExecutionResult(
        run_id="r4",
        case_id="c4",
        target_id="t4",
        start_time=0.0,
        end_time=0.1,
        wall_ms=50.0,
        exit_code=2,
        stderr="usage error: missing flag",
    )
    det = classify_result(result)
    assert det.kind == FindingKind.NONZERO_EXIT
    assert det.severity_hint == "low"
    assert det.confidence == "low"
