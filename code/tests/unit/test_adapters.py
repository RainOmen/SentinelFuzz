"""Unit tests for target adapters."""

import platform
import sys
from pathlib import Path
from sentinelfuzz.adapters.generic_cli import GenericCLIAdapter
from sentinelfuzz.adapters.native_cli import NativeCLIAdapter, detect_binary_type
from sentinelfuzz.adapters.python_cli import PythonCLIAdapter
from sentinelfuzz.models import (
    ExecutionResult,
    FindingKind,
    InputMode,
    TargetKind,
    TargetSpec,
    TestCase,
)


def test_python_cli_adapter_detect_and_prepare(tmp_path: Path):
    adapter = PythonCLIAdapter()
    script = tmp_path / "hello.py"
    script.write_text("import sys\nif __name__ == '__main__': sys.exit(0)", encoding="utf-8")

    candidates = adapter.detect(tmp_path)
    assert len(candidates) == 1
    c = candidates[0]
    assert c.kind == TargetKind.PYTHON_CLI
    assert c.spec is not None

    errors = adapter.validate(c.spec)
    assert len(errors) == 0

    launch = adapter.prepare(c.spec)
    assert sys.executable in launch.argv[0]
    assert str(script.resolve()) in launch.argv[1]


def test_python_cli_encode_case_stdin(tmp_path: Path):
    adapter = PythonCLIAdapter()
    script = tmp_path / "app.py"
    script.write_text("pass", encoding="utf-8")
    spec = TargetSpec(
        target_id="app",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )
    case = TestCase(
        case_id="c1",
        target_id="app",
        payload=b"test input",
        payload_sha256="hash",
        payload_size=10,
        creation_time=0.0,
    )
    binding = adapter.encode_case(case, spec, tmp_path)
    assert binding.stdin_bytes == b"test input"
    assert len(binding.temp_files) == 0


def test_python_cli_encode_case_file(tmp_path: Path):
    adapter = PythonCLIAdapter()
    script = tmp_path / "app.py"
    script.write_text("pass", encoding="utf-8")
    spec = TargetSpec(
        target_id="app",
        kind=TargetKind.PYTHON_CLI,
        root=tmp_path,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}", "--input", "{input_file}"],
        input_mode=InputMode.FILE,
    )
    case = TestCase(
        case_id="c2",
        target_id="app",
        payload=b"file payload",
        payload_sha256="hash",
        payload_size=12,
        creation_time=0.0,
    )
    binding = adapter.encode_case(case, spec, tmp_path)
    assert binding.stdin_bytes is None
    assert len(binding.temp_files) == 1
    assert binding.temp_files[0].read_bytes() == b"file payload"
    assert str(binding.temp_files[0].resolve()) in binding.argv[-1]


def test_python_cli_normalize_result():
    adapter = PythonCLIAdapter()
    raw = ExecutionResult(
        run_id="r1",
        case_id="c1",
        target_id="t1",
        start_time=0.0,
        end_time=0.1,
        wall_ms=100.0,
        stderr="Traceback (most recent call last):\n  File 'app.py', line 10\nRecursionError: maximum recursion depth exceeded\n",
    )
    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.PYTHON_EXCEPTION
    assert hints.subtype == "RecursionError"


def test_native_cli_normalize_asan():
    adapter = NativeCLIAdapter()
    raw = ExecutionResult(
        run_id="r2",
        case_id="c2",
        target_id="t2",
        start_time=0.0,
        end_time=0.1,
        wall_ms=100.0,
        stderr="==12345==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7fff\nREAD of size 4",
    )
    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.SANITIZER_FINDING
    assert hints.subtype == "stack-buffer-overflow"


def test_native_cli_binary_detection(tmp_path: Path):
    elf_file = tmp_path / "target_elf"
    elf_file.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    assert detect_binary_type(elf_file) == ("ELF", "linux")

    pe_file = tmp_path / "target.exe"
    pe_file.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00")
    assert detect_binary_type(pe_file) == ("PE", "windows")
