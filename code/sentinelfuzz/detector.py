"""Evidence classification, crash detection, and CWE mapping."""

from typing import Any, Dict, List, Optional, Tuple
from sentinelfuzz.adapters.base import EvidenceHints
from sentinelfuzz.models import ExecutionResult, FindingKind
from sentinelfuzz.stack_parser import normalize_frames, parse_asan_stack, parse_python_traceback


class Detection:
    def __init__(
        self,
        kind: Optional[FindingKind],
        subtype: str = "",
        normalized_stack: str = "",
        stack_frames: Optional[List[Dict[str, Any]]] = None,
        cwe_candidates: Optional[List[str]] = None,
        severity_hint: str = "medium",
        confidence: str = "medium",
        limitations: Optional[List[str]] = None,
    ) -> None:
        self.kind = kind
        self.subtype = subtype
        self.normalized_stack = normalized_stack
        self.stack_frames = stack_frames or []
        self.cwe_candidates = cwe_candidates or []
        self.severity_hint = severity_hint
        self.confidence = confidence
        self.limitations = limitations or []


def classify_result(
    result: ExecutionResult,
    adapter_hints: Optional[EvidenceHints] = None,
) -> Detection:
    """Classify execution result according to strict priority order.
    
    Priority: SANITIZER > NATIVE_EXCEPTION > CRASH_SIGNAL > PYTHON_EXCEPTION > HANG > NONZERO_EXIT > PASS
    """
    stderr_combined = result.stderr + "\n" + result.stdout

    # 0. Infrastructure / Harness Environment Error (e.g. connection refused, network unreachable)
    # Must NOT be misclassified as a target software crash / vulnerability finding.
    if (adapter_hints and adapter_hints.suspected_kind == FindingKind.ENVIRONMENT_ERROR) or "[CONNECTION_ERROR]" in stderr_combined:
        subtype = (adapter_hints.subtype if adapter_hints else None) or "connection_refused"
        return Detection(
            kind=FindingKind.ENVIRONMENT_ERROR,
            subtype=subtype,
            normalized_stack=f"env:{subtype}",
            stack_frames=[],
            cwe_candidates=[],
            severity_hint="info",
            confidence="high",
            limitations=[
                "Environment or harness infrastructure failure (e.g. connection refused, service down). "
                "This indicates target service was unreachable, NOT a vulnerability in the target software."
            ],
        )

    # 1. AddressSanitizer / UBSan
    if "AddressSanitizer:" in stderr_combined or "ERROR: AddressSanitizer" in stderr_combined:
        asan_type, frames = parse_asan_stack(result.stderr)
        if not asan_type and adapter_hints and adapter_hints.subtype:
            asan_type = adapter_hints.subtype
        norm = normalize_frames(frames)
        cwes = ["CWE-119"]
        if "stack" in asan_type.lower():
            cwes.insert(0, "CWE-121")  # Stack-based Buffer Overflow
        elif "heap" in asan_type.lower():
            cwes.insert(0, "CWE-122")  # Heap-based Buffer Overflow
        elif "use-after-free" in asan_type.lower():
            cwes.insert(0, "CWE-416")  # Use After Free

        return Detection(
            kind=FindingKind.SANITIZER_FINDING,
            subtype=asan_type or "memory-corruption",
            normalized_stack=norm,
            stack_frames=frames,
            cwe_candidates=cwes,
            severity_hint="critical" if "overflow" in asan_type or "free" in asan_type else "high",
            confidence="high",
            limitations=["Sanitizer report parsed directly from runtime stderr."],
        )

    # 2. Windows Native Exceptions (NTSTATUS)
    if result.exception_code is not None:
        code = result.exception_code
        nt_map = {
            0xC0000005: ("STATUS_ACCESS_VIOLATION", ["CWE-476", "CWE-119"], "critical"),
            0xC00000FD: ("STATUS_STACK_OVERFLOW", ["CWE-674", "CWE-400"], "high"),
            0xC000001D: ("STATUS_ILLEGAL_INSTRUCTION", ["CWE-754"], "high"),
            0xC000008E: ("STATUS_FLOAT_DIVIDE_BY_ZERO", ["CWE-369"], "medium"),
            0xC0000094: ("STATUS_INTEGER_DIVIDE_BY_ZERO", ["CWE-369"], "medium"),
        }
        name, cwes, sev = nt_map.get(code, (f"NTSTATUS_{hex(code)}", ["CWE-754"], "medium"))
        return Detection(
            kind=FindingKind.NATIVE_EXCEPTION,
            subtype=name,
            normalized_stack=f"ntstatus:{hex(code)}",
            stack_frames=[],
            cwe_candidates=cwes,
            severity_hint=sev,
            confidence="high",
            limitations=["Native NTSTATUS exception code captured from Windows process returncode."],
        )

    # 3. Linux / POSIX Crash Signals
    if result.signal_code is not None:
        sig = result.signal_code
        sig_map = {
            11: ("SIGSEGV", ["CWE-476", "CWE-119"], "critical"),
            6: ("SIGABRT", ["CWE-754"], "high"),
            4: ("SIGILL", ["CWE-754"], "high"),
            8: ("SIGFPE", ["CWE-369"], "medium"),
            7: ("SIGBUS", ["CWE-119"], "high"),
        }
        name, cwes, sev = sig_map.get(sig, (f"SIG_{sig}", ["CWE-754"], "medium"))
        return Detection(
            kind=FindingKind.CRASH_SIGNAL,
            subtype=name,
            normalized_stack=f"signal:{name}",
            stack_frames=[],
            cwe_candidates=cwes,
            severity_hint=sev,
            confidence="high",
            limitations=["POSIX termination signal captured from process exit status."],
        )

    # 4. HTTP 5xx Server Error / Unhandled Server Exception
    if adapter_hints and adapter_hints.suspected_kind == FindingKind.HTTP_5XX:
        exc_type = ""
        frames = []
        if "Traceback (most recent call last):" in result.stderr:
            exc_type, frames = parse_python_traceback(result.stderr)
        if not exc_type and adapter_hints.subtype:
            exc_type = adapter_hints.subtype

        norm = normalize_frames(frames) if frames else (f"http5xx:{exc_type}" if exc_type else "http5xx:error")
        cwes = ["CWE-754", "CWE-20", "CWE-398"]
        if exc_type == "ZeroDivisionError":
            cwes.insert(0, "CWE-369")
        elif exc_type == "RecursionError":
            cwes.insert(0, "CWE-674")

        subtype = adapter_hints.subtype or (f"500:{exc_type}" if exc_type else "HTTP_500")
        return Detection(
            kind=FindingKind.HTTP_5XX,
            subtype=subtype,
            normalized_stack=norm,
            stack_frames=frames,
            cwe_candidates=cwes,
            severity_hint="high" if frames else "medium",
            confidence="high" if frames else "low",
            limitations=[
                "Captured from HTTP 5xx server response and unhandled exception traceback."
                if frames
                else "Captured from HTTP 5xx server response; no authentic server traceback was present."
            ],
        )

    # 5. Python Unhandled Exception
    if "Traceback (most recent call last):" in result.stderr:
        exc_type, frames = parse_python_traceback(result.stderr)
        if not exc_type and adapter_hints and adapter_hints.subtype:
            exc_type = adapter_hints.subtype
        norm = normalize_frames(frames)
        cwes = ["CWE-754", "CWE-20"]
        sev = "medium"
        if exc_type == "RecursionError":
            cwes.insert(0, "CWE-674")  # Uncontrolled Recursion
            sev = "high"

        return Detection(
            kind=FindingKind.PYTHON_EXCEPTION,
            subtype=exc_type or "UnhandledException",
            normalized_stack=norm or f"exc:{exc_type}",
            stack_frames=frames,
            cwe_candidates=cwes,
            severity_hint=sev,
            confidence="high",
            limitations=["Captured from Python runtime standard error Traceback."],
        )

    # 5. Wall-clock Timeout / Hang
    if result.timed_out:
        return Detection(
            kind=FindingKind.HANG,
            subtype="wall_clock_timeout",
            normalized_stack="hang:timeout",
            stack_frames=[],
            cwe_candidates=["CWE-400", "CWE-1333"],  # Resource exhaustion / ReDoS
            severity_hint="medium",
            confidence="medium",
            limitations=["Process exceeded wall-clock timeout budget and was terminated by watchdog."],
        )

    # 6. Non-zero Exit Code
    if result.exit_code is not None and result.exit_code != 0:
        return Detection(
            kind=FindingKind.NONZERO_EXIT,
            subtype=f"exit_{result.exit_code}",
            normalized_stack=f"exit:{result.exit_code}",
            stack_frames=[],
            cwe_candidates=["CWE-398"],
            severity_hint="low",
            confidence="low",
            limitations=["Non-zero exit code without exception traceback. May indicate normal input rejection."],
        )

    # 7. Normal Pass
    return Detection(kind=None)
