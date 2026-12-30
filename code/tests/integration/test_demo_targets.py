"""Comprehensive integration tests for the four built-in vulnerable targets."""

import platform
import shutil
import subprocess
from pathlib import Path
import pytest

from sentinelfuzz.adapters.python_cli import PythonCLIAdapter
from sentinelfuzz.config import LimitsConfig
from sentinelfuzz.detector import classify_result
from sentinelfuzz.models import ExecutionResult, FindingKind, InputMode, ScanStatus, TargetKind, TargetSpec, TestCase
from sentinelfuzz.runner import execute_case
from sentinelfuzz.scanner import scan_targets
from sentinelfuzz.scheduler import CampaignScheduler


TARGETS_DIR = Path(__file__).resolve().parent.parent.parent / "vulnerable_targets"


def test_scan_built_in_vulnerable_targets_directory():
    """Verify scanner discovers all four targets and handles platform compatibility."""
    candidates = scan_targets(TARGETS_DIR)
    target_ids = [c.target_id for c in candidates]
    assert "exception_parser" in target_ids
    assert "recursion_demo" in target_ids
    assert "redos_demo" in target_ids
    assert "overflow_demo" in target_ids

    current_os = platform.system().lower()
    for c in candidates:
        if c.target_id == "overflow_demo":
            if current_os == "windows":
                assert c.status == ScanStatus.UNSUPPORTED
                assert "cannot run directly on windows" in c.reason.lower()
            elif current_os == "linux":
                assert c.status in (ScanStatus.FOUND, ScanStatus.NEEDS_CONFIG)
        else:
            assert c.status == ScanStatus.FOUND


def test_target_exception_parser_pass_and_crash(tmp_path: Path):
    """Verify exception_parser PASS on valid seed and CRASH on malformed input."""
    script = TARGETS_DIR / "python" / "exception_parser.py"
    adapter = PythonCLIAdapter()
    spec = TargetSpec(
        target_id="exception_parser",
        kind=TargetKind.PYTHON_CLI,
        root=TARGETS_DIR,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    # 1. Valid seed must PASS
    valid_seed = (TARGETS_DIR / "seeds" / "parser" / "valid.txt").read_bytes()
    case_pass = TestCase(
        case_id="tc_pass",
        target_id="exception_parser",
        payload=valid_seed,
        payload_sha256="sha_pass",
        payload_size=len(valid_seed),
        creation_time=0.0,
    )
    b_pass = adapter.encode_case(case_pass, spec, tmp_path)
    res_pass = execute_case(adapter.prepare(spec), b_pass, case_pass, "exception_parser")
    assert res_pass.exit_code == 0
    det_pass = classify_result(res_pass)
    assert det_pass.kind is None  # Normal PASS

    # 2. Trigger divide-by-zero exception
    crash_payload = b'{"action": "divide", "id": 1, "divisor": 0}'
    case_crash = TestCase(
        case_id="tc_crash",
        target_id="exception_parser",
        payload=crash_payload,
        payload_sha256="sha_crash",
        payload_size=len(crash_payload),
        creation_time=0.0,
    )
    b_crash = adapter.encode_case(case_crash, spec, tmp_path)
    res_crash = execute_case(adapter.prepare(spec), b_crash, case_crash, "exception_parser")
    assert res_crash.exit_code != 0
    det_crash = classify_result(res_crash, adapter.normalize_result(res_crash))
    assert det_crash.kind == FindingKind.PYTHON_EXCEPTION
    assert det_crash.subtype == "ZeroDivisionError"


def test_target_recursion_demo_pass_and_crash(tmp_path: Path):
    """Verify recursion_demo PASS on small numbers and RecursionError on large depth."""
    script = TARGETS_DIR / "python" / "recursion_demo.py"
    adapter = PythonCLIAdapter()
    spec = TargetSpec(
        target_id="recursion_demo",
        kind=TargetKind.PYTHON_CLI,
        root=TARGETS_DIR,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    # 1. Valid seed PASS
    valid_seed = (TARGETS_DIR / "seeds" / "recursion" / "valid.txt").read_bytes()
    case_pass = TestCase(
        case_id="tc_pass_rec",
        target_id="recursion_demo",
        payload=valid_seed,
        payload_sha256="sha_rec_pass",
        payload_size=len(valid_seed),
        creation_time=0.0,
    )
    b_pass = adapter.encode_case(case_pass, spec, tmp_path)
    res_pass = execute_case(adapter.prepare(spec), b_pass, case_pass, "recursion_demo")
    assert res_pass.exit_code == 0
    assert "RECURSION_OK:5" in res_pass.stdout

    # 2. Large depth triggers RecursionError
    deep_payload = b"2500"
    case_crash = TestCase(
        case_id="tc_crash_rec",
        target_id="recursion_demo",
        payload=deep_payload,
        payload_sha256="sha_rec_crash",
        payload_size=len(deep_payload),
        creation_time=0.0,
    )
    b_crash = adapter.encode_case(case_crash, spec, tmp_path)
    res_crash = execute_case(adapter.prepare(spec), b_crash, case_crash, "recursion_demo")
    assert res_crash.exit_code != 0
    det_crash = classify_result(res_crash, adapter.normalize_result(res_crash))
    assert det_crash.kind == FindingKind.PYTHON_EXCEPTION
    assert det_crash.subtype == "RecursionError"
    assert "CWE-674" in det_crash.cwe_candidates


def test_target_redos_demo_pass_and_hang(tmp_path: Path):
    """Verify redos_demo PASS on normal strings and HANG on catastrophic backtracking."""
    script = TARGETS_DIR / "python" / "redos_demo.py"
    adapter = PythonCLIAdapter()
    limits = LimitsConfig(timeout_ms=500)  # 500 ms timeout for fast ReDoS test
    spec = TargetSpec(
        target_id="redos_demo",
        kind=TargetKind.PYTHON_CLI,
        root=TARGETS_DIR,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
        limits=limits,
    )

    # 1. Normal match PASS
    valid_seed = (TARGETS_DIR / "seeds" / "redos" / "valid.txt").read_bytes()
    case_pass = TestCase(
        case_id="tc_pass_redos",
        target_id="redos_demo",
        payload=valid_seed,
        payload_sha256="sha_redos_pass",
        payload_size=len(valid_seed),
        creation_time=0.0,
    )
    b_pass = adapter.encode_case(case_pass, spec, tmp_path)
    res_pass = execute_case(adapter.prepare(spec), b_pass, case_pass, "redos_demo")
    assert res_pass.exit_code == 0
    assert res_pass.timed_out is False

    # 2. Catastrophic backtracking string triggers timeout
    evil_payload = b"a" * 28 + b"!"
    case_hang = TestCase(
        case_id="tc_hang_redos",
        target_id="redos_demo",
        payload=evil_payload,
        payload_sha256="sha_redos_hang",
        payload_size=len(evil_payload),
        creation_time=0.0,
    )
    b_hang = adapter.encode_case(case_hang, spec, tmp_path)
    res_hang = execute_case(adapter.prepare(spec), b_hang, case_hang, "redos_demo")
    assert res_hang.timed_out is True
    det_hang = classify_result(res_hang)
    assert det_hang.kind == FindingKind.HANG
    assert "CWE-1333" in det_hang.cwe_candidates


def test_target_native_overflow_classification():
    """Verify that AddressSanitizer output from overflow_demo is accurately classified and mapped to CWE-121."""
    # Simulated genuine ASan stderr output from clang AddressSanitizer
    asan_stderr = """
=================================================================
==31428==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffeefbff540 pc 0x000100000ef0 bp 0x7ffeefbff4e0 sp 0x7ffeefbff4d8
WRITE of size 128 at 0x7ffeefbff540 thread T0
    #0 0x100000ef0 in vulnerable_parse vulnerable_targets/native/overflow_demo.c:16:19
    #1 0x100000f50 in main vulnerable_targets/native/overflow_demo.c:26:5
Address 0x7ffeefbff540 is located in stack of thread T0 at offset 128 in frame
    #0 0x100000e30 in vulnerable_parse vulnerable_targets/native/overflow_demo.c:11
  This frame has 1 object(s):
    [32, 96) 'stack_buffer' <== Memory access at offset 128 overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow vulnerable_targets/native/overflow_demo.c:16:19 in vulnerable_parse
=================================================================
"""
    result = ExecutionResult(
        run_id="run_native_asan",
        case_id="case_native_overflow",
        target_id="overflow_demo",
        start_time=0.0,
        end_time=0.1,
        wall_ms=100.0,
        stderr=asan_stderr,
        exit_code=1,
    )
    det = classify_result(result)
    assert det.kind == FindingKind.SANITIZER_FINDING
    assert det.subtype == "stack-buffer-overflow"
    assert "CWE-121" in det.cwe_candidates
    assert det.severity_hint == "critical"
    assert det.confidence == "high"
