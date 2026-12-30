"""Integration tests for dynamic execution runner, process isolation, and scheduler."""

import sys
import time
from pathlib import Path
from sentinelfuzz.adapters.python_cli import PythonCLIAdapter
from sentinelfuzz.config import LimitsConfig
from sentinelfuzz.models import InputMode, TargetKind, TargetSpec, TestCase
from sentinelfuzz.runner import execute_case
from sentinelfuzz.scheduler import CampaignScheduler


def test_runner_normal_execution(tmp_path: Path):
    script = tmp_path / "echo_target.py"
    script.write_text("import sys\ndata = sys.stdin.read()\nsys.stdout.write(f'ECHO:{data}')\n", encoding="utf-8")

    adapter = PythonCLIAdapter()
    spec = TargetSpec(
        target_id="echo_test",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    case = TestCase(
        case_id="case_001",
        target_id="echo_test",
        payload=b"SentinelfuzzInput",
        payload_sha256="abc",
        payload_size=17,
        creation_time=time.time(),
    )

    binding = adapter.encode_case(case, spec, tmp_path)
    launch_spec = adapter.prepare(spec)

    result = execute_case(launch_spec, binding, case, "echo_test")

    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.stdout == "ECHO:SentinelfuzzInput"
    assert result.stderr == ""


def test_runner_timeout_termination(tmp_path: Path):
    script = tmp_path / "sleep_target.py"
    script.write_text("import time\ntime.sleep(10)\n", encoding="utf-8")

    adapter = PythonCLIAdapter()
    limits = LimitsConfig(timeout_ms=300)  # 300 ms timeout
    spec = TargetSpec(
        target_id="sleep_test",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
        limits=limits,
    )

    case = TestCase(
        case_id="case_sleep",
        target_id="sleep_test",
        payload=b"",
        payload_sha256="empty",
        payload_size=0,
        creation_time=time.time(),
    )

    binding = adapter.encode_case(case, spec, tmp_path)
    launch_spec = adapter.prepare(spec)

    t0 = time.time()
    result = execute_case(launch_spec, binding, case, "sleep_test")
    elapsed = time.time() - t0

    assert result.timed_out is True
    # Wall clock elapsed must be under 2 seconds, not the full 10 seconds of sleep
    assert elapsed < 2.5


def test_runner_large_output_truncation_without_deadlock(tmp_path: Path):
    script = tmp_path / "flood_target.py"
    # Write 100KB to stdout
    script.write_text("import sys\nsys.stdout.write('X' * 102400)\n", encoding="utf-8")

    adapter = PythonCLIAdapter()
    limits = LimitsConfig(timeout_ms=3000, max_output_bytes=4096)
    spec = TargetSpec(
        target_id="flood_test",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
        limits=limits,
    )

    case = TestCase(
        case_id="case_flood",
        target_id="flood_test",
        payload=b"",
        payload_sha256="empty",
        payload_size=0,
        creation_time=time.time(),
    )

    binding = adapter.encode_case(case, spec, tmp_path)
    launch_spec = adapter.prepare(spec)

    result = execute_case(launch_spec, binding, case, "flood_test")

    assert result.exit_code == 0
    assert result.stdout_truncated is True
    assert len(result.stdout) == 4096


def test_runner_exception_capture(tmp_path: Path):
    script = tmp_path / "crash_target.py"
    script.write_text("import sys\nraise ZeroDivisionError('simulated math crash')\n", encoding="utf-8")

    adapter = PythonCLIAdapter()
    spec = TargetSpec(
        target_id="crash_test",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    case = TestCase(
        case_id="case_crash",
        target_id="crash_test",
        payload=b"",
        payload_sha256="empty",
        payload_size=0,
        creation_time=time.time(),
    )

    binding = adapter.encode_case(case, spec, tmp_path)
    launch_spec = adapter.prepare(spec)

    result = execute_case(launch_spec, binding, case, "crash_test")

    assert result.exit_code != 0
    assert "ZeroDivisionError" in result.stderr


def test_campaign_scheduler_budget(tmp_path: Path):
    script = tmp_path / "fast_target.py"
    script.write_text("import sys\nsys.stdin.read()\n", encoding="utf-8")

    spec = TargetSpec(
        target_id="fast_test",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    executed_results = []

    def on_done(tc, res):
        executed_results.append(res)

    scheduler = CampaignScheduler(
        data_dir=tmp_path,
        targets=[spec],
        seed=42,
        budget_sec=5.0,
        max_cases=10,
        on_case_done=on_done,
    )
    state = scheduler.run()

    assert state.total_cases == 10
    assert state.status == "COMPLETED"
    assert len(executed_results) == 10
