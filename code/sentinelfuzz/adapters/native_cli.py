"""Target adapter for compiled native CLI binaries and C/C++ programs."""

import os
import platform
import re
from pathlib import Path
from typing import List, Optional, Tuple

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


def detect_binary_type(path: Path) -> Optional[Tuple[str, str]]:
    """Inspect file header magic bytes to detect binary format and target OS.
    
    Returns (format, target_os) or None if not a known binary.
    """
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
            if magic.startswith(b"\x7fELF"):
                return ("ELF", "linux")
            elif magic.startswith(b"MZ"):
                return ("PE", "windows")
            elif magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
                return ("Mach-O", "darwin")
    except Exception:
        pass
    return None


class NativeCLIAdapter(TargetAdapter):
    """Adapter for native compiled binaries (ELF, PE) with Sanitizer support."""

    @property
    def kind(self) -> TargetKind:
        return TargetKind.NATIVE_CLI

    def detect(self, root: Path) -> List[Candidate]:
        candidates: List[Candidate] = []
        if not root.exists() or not root.is_dir():
            return candidates

        current_os = platform.system().lower()
        ignore_dirs = {".git", ".venv", "venv", "__pycache__", "tests", ".tox"}

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in ignore_dirs and not d.startswith(".")]
            current_path = Path(dirpath)

            for filename in filenames:
                file_path = current_path / filename
                rel_path = file_path.relative_to(root)

                # Check for compiled binary
                bin_info = detect_binary_type(file_path)
                if bin_info:
                    fmt, target_os = bin_info
                    target_id = rel_path.as_posix().replace("/", "_")
                    
                    spec = TargetSpec(
                        target_id=target_id,
                        kind=TargetKind.NATIVE_CLI,
                        root=root.resolve(),
                        entrypoint=file_path.resolve(),
                        argv_template=["{entrypoint}"],
                        input_mode=InputMode.STDIN,
                        cwd=root.resolve(),
                        platforms=[target_os],
                        probe_confidence=0.9,
                        notes=f"Native {fmt} executable for {target_os}",
                    )

                    if target_os == current_os or (target_os == "linux" and current_os == "linux"):
                        candidates.append(
                            Candidate(
                                target_id=target_id,
                                kind=TargetKind.NATIVE_CLI,
                                status=ScanStatus.FOUND,
                                spec=spec,
                                reason=f"Found executable {fmt} binary compatible with host OS ({current_os})",
                            )
                        )
                    else:
                        candidates.append(
                            Candidate(
                                target_id=target_id,
                                kind=TargetKind.NATIVE_CLI,
                                status=ScanStatus.UNSUPPORTED,
                                spec=spec,
                                reason=f"{fmt} binary built for {target_os} cannot run directly on {current_os} host",
                                diagnostics=[f"Platform mismatch: binary={target_os}, host={current_os}"],
                            )
                        )
                    continue

                # Check for C/C++ source files (not compiled)
                if filename.endswith((".c", ".cpp", ".cc", ".cxx")):
                    target_id = rel_path.as_posix().replace("/", "_").rsplit(".", 1)[0]
                    candidates.append(
                        Candidate(
                            target_id=target_id,
                            kind=TargetKind.NATIVE_CLI,
                            status=ScanStatus.NEEDS_CONFIG,
                            spec=None,
                            reason=f"C/C++ source file '{filename}' detected. Requires explicit compilation before fuzzing.",
                            diagnostics=["Source files are never compiled automatically without authorization"],
                        )
                    )

        return candidates

    def validate(self, spec: TargetSpec) -> List[str]:
        errors: List[str] = []
        if spec.kind != TargetKind.NATIVE_CLI:
            errors.append(f"Invalid kind for NativeCLIAdapter: {spec.kind}")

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
                f"Platform mismatch: Target specifies {spec.platforms}, but current host OS is {current_os}"
            )

        return errors

    def prepare(self, spec: TargetSpec) -> LaunchSpec:
        argv = []
        for token in spec.argv_template:
            token = token.replace("{entrypoint}", str(spec.entrypoint.resolve()))
            argv.append(token)

        cwd = (spec.cwd or spec.root).resolve()

        safe_env = {
            "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:symbolize=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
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
        combined_output = raw.stderr + "\n" + raw.stdout

        # AddressSanitizer / UBSan pattern matching
        if "AddressSanitizer:" in combined_output or "ERROR: AddressSanitizer" in combined_output:
            hints.suspected_kind = FindingKind.SANITIZER_FINDING
            match = re.search(r"AddressSanitizer:\s*([A-Za-z\-]+)", combined_output)
            if match:
                hints.subtype = match.group(1).strip()
            return hints

        # Signal-based crash on Linux
        if raw.signal_code is not None:
            hints.suspected_kind = FindingKind.CRASH_SIGNAL
            sig_names = {
                11: "SIGSEGV",
                6: "SIGABRT",
                4: "SIGILL",
                8: "SIGFPE",
                7: "SIGBUS",
            }
            hints.subtype = sig_names.get(raw.signal_code, f"SIG_{raw.signal_code}")
            return hints

        # Native exception codes on Windows (e.g. 0xC0000005)
        if raw.exception_code is not None or (raw.exit_code is not None and (raw.exit_code < -1000 or raw.exit_code > 0x80000000)):
            code = raw.exception_code if raw.exception_code is not None else (raw.exit_code & 0xFFFFFFFF)
            hints.suspected_kind = FindingKind.NATIVE_EXCEPTION
            ntstatus_map = {
                0xC0000005: "STATUS_ACCESS_VIOLATION",
                0xC00000FD: "STATUS_STACK_OVERFLOW",
                0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
                0xC000008E: "STATUS_FLOAT_DIVIDE_BY_ZERO",
                0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
            }
            hints.subtype = ntstatus_map.get(code, hex(code))
            return hints

        return hints
