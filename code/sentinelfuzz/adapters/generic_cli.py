"""Generic CLI target adapter for custom executable commands."""

import os
import platform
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


class GenericCLIAdapter(TargetAdapter):
    """Adapter for running arbitrary CLI binaries configured with exact argv templates."""

    @property
    def kind(self) -> TargetKind:
        return TargetKind.GENERIC_CLI

    def detect(self, root: Path) -> List[Candidate]:
        candidates: List[Candidate] = []
        if not root.exists() or not root.is_dir():
            return candidates

        ignore_dirs = {".git", ".venv", "venv", "__pycache__", "tests", ".tox"}

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ignore_dirs and not d.startswith(".")]
            current_path = Path(dirpath)

            for filename in filenames:
                file_path = current_path / filename
                rel_path = file_path.relative_to(root)

                # Shell scripts or generic binaries without extension
                if filename.endswith((".sh", ".bash", ".bat", ".cmd")):
                    target_id = rel_path.as_posix().replace("/", "_")
                    candidates.append(
                        Candidate(
                            target_id=target_id,
                            kind=TargetKind.GENERIC_CLI,
                            status=ScanStatus.NEEDS_CONFIG,
                            spec=None,
                            reason=f"Script '{filename}' detected. Generic CLI scripts require a manifest (fuzz-target.yaml) specifying input channel and argv template.",
                            diagnostics=["Generic CLI targets must not be blindly executed without manifest definition"],
                        )
                    )

        return candidates

    def validate(self, spec: TargetSpec) -> List[str]:
        errors: List[str] = []
        if spec.kind != TargetKind.GENERIC_CLI:
            errors.append(f"Invalid kind for GenericCLIAdapter: {spec.kind}")

        if not spec.entrypoint.exists():
            errors.append(f"Entrypoint does not exist: {spec.entrypoint}")
        elif not spec.entrypoint.is_file():
            errors.append(f"Entrypoint is not a regular file: {spec.entrypoint}")

        try:
            spec.entrypoint.resolve().relative_to(spec.root.resolve())
        except ValueError:
            errors.append(f"Entrypoint {spec.entrypoint} escapes root directory {spec.root}")

        current_os = platform.system().lower()
        if spec.platforms and current_os not in spec.platforms:
            errors.append(
                f"Platform mismatch: Target specifies {spec.platforms}, current host is {current_os}"
            )

        return errors

    def prepare(self, spec: TargetSpec) -> LaunchSpec:
        argv = []
        for token in spec.argv_template:
            token = token.replace("{entrypoint}", str(spec.entrypoint.resolve()))
            argv.append(token)

        cwd = (spec.cwd or spec.root).resolve()

        safe_env = {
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
        if raw.signal_code is not None:
            hints.suspected_kind = FindingKind.CRASH_SIGNAL
            hints.subtype = f"SIG_{raw.signal_code}"
        elif raw.exit_code is not None and raw.exit_code != 0:
            hints.suspected_kind = FindingKind.NONZERO_EXIT
            hints.subtype = f"exit_{raw.exit_code}"
        return hints
