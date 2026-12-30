"""Target adapter for Python command-line applications."""

import os
import re
import sys
from pathlib import Path
from typing import List, Optional

from sentinelfuzz.adapters.base import EvidenceHints, InputBinding, LaunchSpec, TargetAdapter
from sentinelfuzz.models import (
    Candidate,
    ExecutionResult,
    FindingKind,
    InputMode,
    ScanStatus,
    TargetKind,
    TargetSpec,
    TestCase,
)


class PythonCLIAdapter(TargetAdapter):
    """Adapter for testing standalone Python CLI scripts and packages."""

    @property
    def kind(self) -> TargetKind:
        return TargetKind.PYTHON_CLI

    def detect(self, root: Path) -> List[Candidate]:
        candidates: List[Candidate] = []
        if not root.exists() or not root.is_dir():
            return candidates

        ignore_dirs = {".git", ".venv", "venv", "__pycache__", "tests", "site-packages", ".tox"}

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ignore_dirs and not d.startswith(".")]
            current_path = Path(dirpath)

            for filename in filenames:
                if not filename.endswith(".py") or filename.startswith("test_") or filename.startswith("__"):
                    continue

                py_file = current_path / filename
                rel_path = py_file.relative_to(root)

                # Check statically for executable CLI indicator
                is_cli = False
                has_sys_stdin = False
                try:
                    with open(py_file, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read(4096)
                        if "__main__" in content or "sys.argv" in content or "sys.stdin" in content or "argparse" in content:
                            is_cli = True
                        if "sys.stdin" in content:
                            has_sys_stdin = True
                except Exception:
                    pass

                target_id = rel_path.as_posix().replace("/", "_").replace(".py", "")
                input_mode = InputMode.STDIN if has_sys_stdin else InputMode.STDIN

                spec = TargetSpec(
                    target_id=target_id,
                    kind=TargetKind.PYTHON_CLI,
                    root=root.resolve(),
                    entrypoint=py_file.resolve(),
                    argv_template=["{python}", "{entrypoint}"],
                    input_mode=input_mode,
                    cwd=root.resolve(),
                    platforms=["linux", "windows", "darwin"],
                    probe_confidence=0.8 if is_cli else 0.5,
                    notes=f"Auto-detected Python CLI script {rel_path}",
                )

                candidates.append(
                    Candidate(
                        target_id=target_id,
                        kind=TargetKind.PYTHON_CLI,
                        status=ScanStatus.FOUND,
                        spec=spec,
                        reason="Detected standalone Python script with CLI entrypoint" if is_cli else "Detected Python file",
                        diagnostics=[] if is_cli else ["File does not explicitly reference __main__ or sys.argv"],
                    )
                )

        return candidates

    def validate(self, spec: TargetSpec) -> List[str]:
        errors: List[str] = []
        if spec.kind != TargetKind.PYTHON_CLI:
            errors.append(f"Invalid kind for PythonCLIAdapter: {spec.kind}")

        if not spec.entrypoint.exists():
            errors.append(f"Entrypoint does not exist: {spec.entrypoint}")
        elif not spec.entrypoint.is_file():
            errors.append(f"Entrypoint is not a regular file: {spec.entrypoint}")
        elif not spec.entrypoint.name.endswith(".py"):
            errors.append(f"Python entrypoint must end with .py: {spec.entrypoint}")

        try:
            # Enforce that entrypoint is within root directory (prevent escaping)
            spec.entrypoint.resolve().relative_to(spec.root.resolve())
        except ValueError:
            errors.append(f"Entrypoint {spec.entrypoint} escapes root directory {spec.root}")

        return errors

    def prepare(self, spec: TargetSpec) -> LaunchSpec:
        python_exe = sys.executable
        argv = []
        for token in spec.argv_template:
            token = token.replace("{python}", python_exe)
            token = token.replace("{entrypoint}", str(spec.entrypoint.resolve()))
            argv.append(token)

        cwd = (spec.cwd or spec.root).resolve()
        
        # Build safe isolated environment
        safe_env = {
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
        }
        for k in spec.env_allowlist:
            if k in os.environ:
                safe_env[k] = os.environ[k]

        return LaunchSpec(
            argv=argv,
            cwd=cwd,
            env=safe_env,
            input_mode=spec.input_mode,
            timeout_ms=spec.limits.timeout_ms,
            memory_mb=spec.limits.memory_mb,
            max_output_bytes=spec.limits.max_output_bytes,
        )

    def encode_case(self, case: TestCase, spec: TargetSpec, temp_dir: Path) -> InputBinding:
        launch = self.prepare(spec)
        argv = list(launch.argv)
        temp_files: List[Path] = []
        stdin_bytes: Optional[bytes] = None

        if spec.input_mode == InputMode.STDIN:
            stdin_bytes = case.payload
        elif spec.input_mode == InputMode.FILE:
            input_file = temp_dir / "input.bin"
            input_file.write_bytes(case.payload)
            temp_files.append(input_file)
            argv = [arg.replace("{input_file}", str(input_file.resolve())) for arg in argv]
            if "{input_file}" not in " ".join(spec.argv_template):
                argv.append(str(input_file.resolve()))
        elif spec.input_mode == InputMode.ARGV:
            payload_str = case.payload.decode("utf-8", errors="replace").replace("\x00", "").replace("\n", " ")
            argv = [arg.replace("{input_arg}", payload_str) for arg in argv]
            if "{input_arg}" not in " ".join(spec.argv_template):
                argv.append(payload_str)

        return InputBinding(argv=argv, stdin_bytes=stdin_bytes, temp_files=temp_files)

    def normalize_result(self, raw: ExecutionResult) -> EvidenceHints:
        hints = EvidenceHints()
        if "Traceback (most recent call last):" in raw.stderr:
            hints.suspected_kind = FindingKind.PYTHON_EXCEPTION
            lines = raw.stderr.strip().splitlines()
            for line in reversed(lines):
                line = line.strip()
                if line and ":" in line:
                    exc_type = line.split(":", 1)[0].strip()
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", exc_type):
                        hints.subtype = exc_type
                        break
        return hints
