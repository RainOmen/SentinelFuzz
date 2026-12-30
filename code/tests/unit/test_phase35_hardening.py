"""Regression tests for Phase 3.5 engineering hardening.

Covers:
1. Finding ID global uniqueness across multiple campaigns and persistence without overwriting.
2. Continuous process tree RSS sampling and resource limit exceeded enforcement.
3. Bounded streaming I/O truncation without memory explosion.
4. Process tree cleanup and orphan handling.
5. Fingerprint-preserving minimization with separate original and minimized repro stats.
6. Web API directory traversal and sensitive path confinement.
"""

import json
from pathlib import Path
import sys
import time
import pytest

from sentinelfuzz.adapters.base import InputBinding, LaunchSpec
from sentinelfuzz.config import LimitsConfig
from sentinelfuzz.detector import Detection, classify_result
from sentinelfuzz.models import (
    CampaignState,
    ExecutionResult,
    Finding,
    FindingKind,
    InputMode,
    TargetKind,
    TargetSpec,
    TestCase,
)
from sentinelfuzz.monitor import ExecutionSupervisor, ProcessWatcher
from sentinelfuzz.replay import replay_finding
from sentinelfuzz.runner import execute_case
from sentinelfuzz.storage import ArtifactStore, SqliteWriter
from sentinelfuzz.triage import TriageManager, compute_fingerprint
from sentinelfuzz.web.service import CampaignService


def test_finding_id_uniqueness_across_campaigns(tmp_path: Path):
    """Verify Findings from two different campaigns have unique IDs and do not overwrite each other in SQLite."""
    db_path = tmp_path / "test_findings.sqlite3"
    writer = SqliteWriter(db_path)

    spec = TargetSpec(
        target_id="test_target",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=tmp_path / "test.py",
        argv_template=["{entrypoint}"],
    )
    case = TestCase(
        case_id="case_1",
        target_id="test_target",
        payload=b"test_payload",
        payload_sha256="sha_test",
        payload_size=12,
        creation_time=time.time(),
    )
    result = ExecutionResult(
        run_id="run_1",
        case_id="case_1",
        target_id="test_target",
        start_time=1.0,
        end_time=2.0,
        wall_ms=1000.0,
    )
    detection = Detection(
        kind=FindingKind.PYTHON_EXCEPTION,
        subtype="KeyError",
        severity_hint="medium",
        confidence="high",
        normalized_stack="test.py:42 in func",
    )

    # Campaign 1 triage
    mgr1 = TriageManager()
    f1 = mgr1.triage_result("camp_001", spec, case, result, detection)
    assert f1 is not None
    assert f1.finding_id == "camp_001-F0001"
    writer.save_finding(f1)

    # Campaign 2 triage (same exception, different campaign)
    mgr2 = TriageManager()
    f2 = mgr2.triage_result("camp_002", spec, case, result, detection)
    assert f2 is not None
    assert f2.finding_id == "camp_002-F0001"
    writer.save_finding(f2)

    # Verify both findings exist in SQLite without collision or overwriting
    writer_reopened = SqliteWriter(db_path)
    retrieved_f1 = writer_reopened.get_finding("camp_001-F0001")
    retrieved_f2 = writer_reopened.get_finding("camp_002-F0001")

    assert retrieved_f1 is not None
    assert retrieved_f2 is not None
    assert retrieved_f1.campaign_id == "camp_001"
    assert retrieved_f2.campaign_id == "camp_002"

    all_findings = writer_reopened.list_all_findings()
    assert len(all_findings) == 2
    assert {f.finding_id for f in all_findings} == {"camp_001-F0001", "camp_002-F0001"}


def test_bounded_streaming_output_truncation(tmp_path: Path):
    """Verify that a target outputting continuous massive bytes is strictly truncated at max_output_bytes."""
    script = tmp_path / "flood.py"
    # Prints 50,000 lines of text (approx 1MB)
    script.write_text("""
import sys
for _ in range(50000):
    sys.stdout.write("ABCDEFGHIJ" * 2 + "\\n")
sys.stdout.flush()
""", encoding="utf-8")

    launch_spec = LaunchSpec(
        argv=[sys.executable, str(script)],
        cwd=tmp_path,
        env={},
        timeout_ms=5000,
        memory_mb=128,
        max_output_bytes=4096,  # Cap at 4KB
    )
    binding = InputBinding(argv=[sys.executable, str(script)])
    case = TestCase(
        case_id="case_flood",
        target_id="target_flood",
        payload=b"",
        payload_sha256="empty",
        payload_size=0,
        creation_time=time.time(),
    )

    result = execute_case(launch_spec, binding, case, "target_flood")
    assert result.stdout_truncated is True
    # Output in result text should be strictly bounded around 4KB
    assert len(result.stdout.encode("utf-8")) <= 4096


def test_resource_limit_exceeded_enforcement(tmp_path: Path):
    """Verify that a target exceeding memory limit is detected and terminated with resource_limit_exceeded."""
    script = tmp_path / "mem_hog.py"
    # Allocates 150MB of memory
    script.write_text("""
import time
data = bytearray(150 * 1024 * 1024)
time.sleep(2.0)
""", encoding="utf-8")

    launch_spec = LaunchSpec(
        argv=[sys.executable, str(script)],
        cwd=tmp_path,
        env={},
        timeout_ms=5000,
        memory_mb=50,  # Hard limit 50MB
        max_output_bytes=4096,
    )
    binding = InputBinding(argv=[sys.executable, str(script)])
    case = TestCase(
        case_id="case_mem",
        target_id="target_mem",
        payload=b"",
        payload_sha256="empty",
        payload_size=0,
        creation_time=time.time(),
    )

    result = execute_case(launch_spec, binding, case, "target_mem")
    assert result.resource_limit_exceeded is True
    assert result.peak_rss_bytes > 0


def test_process_tree_cleanup_on_exit(tmp_path: Path):
    """Verify supervisor kills surviving child processes even after parent finishes."""
    parent_script = tmp_path / "parent.py"
    child_script = tmp_path / "child.py"

    child_script.write_text("""
import time
time.sleep(10.0)
""", encoding="utf-8")

    parent_script.write_text(f"""
import subprocess, sys, time
p = subprocess.Popen([sys.executable, r"{child_script}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print("SPAWNED", p.pid, flush=True)
time.sleep(0.1)
""", encoding="utf-8")

    launch_spec = LaunchSpec(
        argv=[sys.executable, str(parent_script)],
        cwd=tmp_path,
        env={},
        timeout_ms=3000,
        memory_mb=128,
        max_output_bytes=4096,
    )
    binding = InputBinding(argv=[sys.executable, str(parent_script)])
    case = TestCase(
        case_id="case_tree",
        target_id="target_tree",
        payload=b"",
        payload_sha256="empty",
        payload_size=0,
        creation_time=time.time(),
    )

    result = execute_case(launch_spec, binding, case, "target_tree")
    assert result.exit_code == 0

    import psutil
    child_pid = None
    for line in result.stdout.splitlines():
        if "SPAWNED" in line:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                child_pid = int(parts[1])
                break

    assert child_pid is not None, f"Child PID was not captured from stdout: {result.stdout}"
    time.sleep(0.5)
    assert not psutil.pid_exists(child_pid), f"Orphaned child PID {child_pid} survived supervisor termination!"


def test_replay_strict_fingerprint_matching(tmp_path: Path):
    """Verify replay strictly checks fingerprint and updates separate original and minimized stats."""
    from sentinelfuzz.adapters.python_cli import PythonCLIAdapter

    script = tmp_path / "fault.py"
    script.write_text("""
import sys
line = sys.stdin.read().strip()
def trigger_a():
    raise KeyError("exact_key")
def trigger_b():
    raise ValueError("other_val")

if line == "CRASH":
    trigger_a()
elif line == "DIFF_CRASH":
    trigger_b()
print("OK")
""", encoding="utf-8")

    spec = TargetSpec(
        target_id="fault_target",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
        limits=LimitsConfig(timeout_ms=2000),
    )
    adapter = PythonCLIAdapter()

    init_case = TestCase(
        case_id="case_init",
        target_id=spec.target_id,
        payload=b"CRASH",
        payload_sha256="crash_hash",
        payload_size=5,
        creation_time=time.time(),
    )
    init_binding = adapter.encode_case(init_case, spec, tmp_path)
    init_res = execute_case(adapter.prepare(spec), init_binding, init_case, spec.target_id)
    init_det = classify_result(init_res, adapter.normalize_result(init_res))

    fp_expected = compute_fingerprint(
        target_id=spec.target_id,
        kind=init_det.kind,
        subtype=init_det.subtype,
        normalized_stack=init_det.normalized_stack,
    )

    finding = Finding(
        finding_id="camp_test-F0001",
        campaign_id="camp_test",
        target_id=spec.target_id,
        kind=init_det.kind,
        subtype=init_det.subtype,
        fingerprint_v1=fp_expected,
        first_seen=1.0,
        last_seen=2.0,
        stack_frames=init_det.stack_frames,
        repro_recipe={
            "entrypoint": str(script),
            "cwd": str(tmp_path),
            "argv_template": ["{python}", "{entrypoint}"],
            "input_mode": "stdin",
            "limits": spec.limits.model_dump(),
        },
    )

    # 1. Replay with exact matching payload
    success, att, is_stable = replay_finding(finding, spec, adapter, b"CRASH", attempts=2, is_minimized=False)
    assert success == 2
    assert is_stable is True
    assert finding.original_repro_success == 2
    assert finding.original_repro_attempts == 2

    # 2. Replay with a payload triggering a different KeyError (fingerprint mismatch)
    success_diff, att_diff, is_stable_diff = replay_finding(finding, spec, adapter, b"DIFF_CRASH", attempts=2, is_minimized=True)
    assert success_diff == 0
    assert is_stable_diff is False
    assert finding.minimized_repro_success == 0
    assert finding.minimized_repro_attempts == 2


def test_web_service_sensitive_path_restriction(tmp_path: Path):
    """Verify Web API scan and start_campaign reject sensitive system paths and non-existent paths."""
    svc = CampaignService(data_dir=tmp_path)

    sensitive_path = "C:\\Windows\\System32" if sys.platform == "win32" else "/etc"
    with pytest.raises(PermissionError):
        svc.scan(sensitive_path)

    with pytest.raises(PermissionError):
        svc.start_campaign(sensitive_path)

    non_existent = "C:\\non_existent_folder_xyz_123" if sys.platform == "win32" else "/non_existent_folder_xyz_123"
    with pytest.raises(FileNotFoundError):
        svc.scan(non_existent)

    with pytest.raises(FileNotFoundError):
        svc.start_campaign(non_existent)


def test_windows_job_object_containment_failure_policy(monkeypatch, tmp_path: Path):
    """Verify that if Windows Job Object containment fails, execution aborts and terminates process."""
    if sys.platform != "win32":
        return

    from sentinelfuzz.win32_job import WindowsJobObject

    def fake_assign(self, handle):
        raise OSError("Simulated Windows Job Object access denial")

    monkeypatch.setattr(WindowsJobObject, "assign_process", fake_assign)

    script = tmp_path / "target.py"
    script.write_text("print('HELLO')", encoding="utf-8")

    launch_spec = LaunchSpec(
        argv=[sys.executable, str(script)],
        cwd=tmp_path,
        env={},
        timeout_ms=2000,
        memory_mb=64,
        max_output_bytes=1024,
    )
    binding = InputBinding(argv=[sys.executable, str(script)])
    case = TestCase(
        case_id="c_fail",
        target_id="t_fail",
        payload=b"",
        payload_sha256="",
        payload_size=0,
        creation_time=time.time(),
    )

    result = execute_case(launch_spec, binding, case, "t_fail")
    assert result.worker_error is not None
    assert "AssignProcessToJobObject failed" in result.worker_error
    assert result.environment.get("isolation") == "job_object_assign_failed"
    assert result.environment.get("memory_enforcement") == "none"


def test_execution_memory_enforcement_metadata(tmp_path: Path):
    """Verify execution metadata distinguishes Windows Job Object kernel limit vs degraded soft polling."""
    script = tmp_path / "hello.py"
    script.write_text("print('HI')", encoding="utf-8")
    launch_spec = LaunchSpec(
        argv=[sys.executable, str(script)],
        cwd=tmp_path,
        env={},
        timeout_ms=2000,
        memory_mb=64,
        max_output_bytes=1024,
    )
    binding = InputBinding(argv=[sys.executable, str(script)])
    case = TestCase(
        case_id="c_meta",
        target_id="t_meta",
        payload=b"",
        payload_sha256="",
        payload_size=0,
        creation_time=time.time(),
    )
    res = execute_case(launch_spec, binding, case, "t_meta")
    if sys.platform == "win32":
        assert res.environment.get("memory_enforcement") == "win32_job_object_kernel_hard_limit"
    else:
        assert res.environment.get("memory_enforcement") == "psutil_rss_supervisor_soft_polling"

    # Test degraded / containment-only scenario (no kernel memory limit configured)
    launch_spec_no_mem = LaunchSpec(
        argv=[sys.executable, str(script)],
        cwd=tmp_path,
        env={},
        timeout_ms=2000,
        memory_mb=0,
        max_output_bytes=1024,
    )
    res_degraded = execute_case(launch_spec_no_mem, binding, case, "t_meta_degraded")
    if sys.platform == "win32":
        assert res_degraded.environment.get("memory_enforcement") == "win32_job_containment_only_memory_soft_polling"
    else:
        assert res_degraded.environment.get("memory_enforcement") == "psutil_rss_supervisor_soft_polling"


def test_replay_strict_vs_behavioral_match(tmp_path: Path):
    """Verify replay strictly requires fingerprint_v1 match and does not count behavioral matches as success."""
    from sentinelfuzz.adapters.python_cli import PythonCLIAdapter

    script = tmp_path / "custom.py"
    script.write_text("""
import sys
x = sys.stdin.read().strip()
if x == "A":
    sys.exit(42)
elif x == "B":
    sys.exit(43)
""", encoding="utf-8")

    spec = TargetSpec(
        target_id="custom_target",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
        limits=LimitsConfig(timeout_ms=2000),
    )
    adapter = PythonCLIAdapter()

    finding = Finding(
        finding_id="camp_b-F0001",
        campaign_id="camp_b",
        target_id=spec.target_id,
        kind=FindingKind.NONZERO_EXIT,
        subtype="exit_42",
        fingerprint_v1=compute_fingerprint(spec.target_id, FindingKind.NONZERO_EXIT, "exit_42", "exit:42"),
        first_seen=1.0,
        last_seen=2.0,
        stack_frames=[],
        repro_recipe={
            "entrypoint": str(script),
            "cwd": str(tmp_path),
            "argv_template": ["{python}", "{entrypoint}"],
            "input_mode": "stdin",
            "limits": spec.limits.model_dump(),
        },
    )

    # Replay with payload "A" (exact match)
    succ_a, att_a, stable_a = replay_finding(finding, spec, adapter, b"A", attempts=2)
    assert succ_a == 2
    assert stable_a is True

    # Replay with payload "B" (exit_43: same kind, but different subtype/fingerprint)
    succ_b, att_b, stable_b = replay_finding(finding, spec, adapter, b"B", attempts=2)
    assert succ_b == 0
    assert stable_b is False
    assert any("Observed low-confidence behavioral match" in lim for lim in finding.limitations)

