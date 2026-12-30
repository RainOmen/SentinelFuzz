"""Target adapter for local HTTP REST APIs."""

import os
from pathlib import Path
import sys
from typing import List
import urllib.parse

from sentinelfuzz.adapters.base import (
    EvidenceHints,
    InputBinding,
    LaunchSpec,
    TargetAdapter,
)
from sentinelfuzz.adapters.http_harness import validate_loopback_url
from sentinelfuzz.config import LimitsConfig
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


def _get_harness_path() -> str:
    """Return absolute path to standalone http_harness.py script."""
    return str(Path(__file__).resolve().parent / "http_harness.py")


class HttpApiAdapter(TargetAdapter):
    """Adapter for testing local HTTP APIs under controlled loopback isolation."""

    @property
    def kind(self) -> TargetKind:
        return TargetKind.HTTP_API

    def detect(self, root: Path) -> List[Candidate]:
        """Scan directory and discover potential HTTP API targets."""
        candidates: List[Candidate] = []
        root = root.resolve()

        if not root.exists() or not root.is_dir():
            return candidates

        # Check for typical todo_api server file
        candidate_paths = [
            root / "todo_api" / "server.py",
            root / "server.py",
            root / "app.py",
        ]

        for p in candidate_paths:
            if p.exists() and p.is_file():
                try:
                    content = p.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue

                if "FastAPI" in content or "uvicorn" in content or "todo" in content.lower():
                    tid = "todo_api" if "todo" in str(p).lower() else p.stem
                    spec = TargetSpec(
                        target_id=tid,
                        kind=TargetKind.HTTP_API,
                        root=root,
                        entrypoint=p,
                        argv_template=["http://127.0.0.1:8001"],
                        input_mode=InputMode.STDIN,
                        cwd=root,
                        limits=LimitsConfig(timeout_ms=2000, memory_mb=256),
                        notes="Discovered local HTTP API target",
                    )
                    candidates.append(
                        Candidate(
                            target_id=tid,
                            kind=TargetKind.HTTP_API,
                            status=ScanStatus.FOUND,
                            spec=spec,
                            reason=f"Found local HTTP API service at {p.name}",
                        )
                    )
                    break

        return candidates

    def validate(self, spec: TargetSpec) -> List[str]:
        """Validate HTTP API target specification. Ensures strict loopback SSRF safety."""
        errors: List[str] = []

        if not spec.argv_template:
            errors.append("TargetSpec argv_template must specify target base URL (e.g. ['http://127.0.0.1:8001']).")
            return errors

        target_url = spec.argv_template[0]
        try:
            validate_loopback_url(target_url)
        except Exception as e:
            errors.append(f"Invalid or prohibited target URL '{target_url}': {e}")

        return errors

    def prepare(self, spec: TargetSpec) -> LaunchSpec:
        """Prepare LaunchSpec invoking the isolated Python HTTP client harness."""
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
            argv=[sys.executable, _get_harness_path()],
            cwd=spec.root,
            env=safe_env,
            timeout_ms=spec.limits.timeout_ms,
            memory_mb=spec.limits.memory_mb,
            max_output_bytes=spec.limits.max_output_bytes,
        )

    def encode_case(self, case: TestCase, spec: TargetSpec, temp_dir: Path) -> InputBinding:
        """Write test case payload to temporary file and bind harness command-line."""
        base_url = spec.argv_template[0] if spec.argv_template else "http://127.0.0.1:8001"
        payload_file = temp_dir / "http_request.bin"
        payload_file.write_bytes(case.payload)

        timeout_sec = max(spec.limits.timeout_ms / 1000.0, 0.1)

        argv = [
            sys.executable,
            _get_harness_path(),
            "--url",
            base_url,
            "--payload",
            str(payload_file),
            "--timeout",
            str(timeout_sec),
            "--max-bytes",
            str(spec.limits.max_output_bytes),
        ]

        return InputBinding(
            argv=argv,
            stdin_bytes=None,
            temp_files=[payload_file],
        )

    def normalize_result(self, raw: ExecutionResult) -> EvidenceHints:
        """Extract HTTP status code and server exception hints from execution output."""
        hints = EvidenceHints()
        combined_err = raw.stderr

        if "[HTTP_STATUS] 5" in combined_err or "[HTTP_STATUS] 5" in raw.stdout:
            subtype = "HTTP_500"
            for line in combined_err.splitlines():
                if line.startswith("[ERROR_TYPE]"):
                    err_name = line.split("]", 1)[1].strip()
                    if err_name:
                        subtype = f"500:{err_name}"
                        break

            hints.suspected_kind = FindingKind.HTTP_5XX
            hints.subtype = subtype
            hints.notes.append(f"HTTP 5xx server error detected ({subtype}).")
            return hints

        if "[CONNECTION_ERROR]" in combined_err or raw.exit_code == 2:
            hints.suspected_kind = FindingKind.ENVIRONMENT_ERROR
            hints.subtype = "connection_refused"
            hints.notes.append("Failed to establish TCP connection to local HTTP target.")
            return hints

        if raw.timed_out or "[TIMEOUT_ERROR]" in combined_err:
            hints.suspected_kind = FindingKind.HANG
            hints.subtype = "http_timeout"
            hints.notes.append("HTTP request timed out before receiving server response.")
            return hints

        if "SECURITY_ERROR" in combined_err or "[SECURITY_ERROR]" in combined_err:
            hints.suspected_kind = FindingKind.ENVIRONMENT_ERROR
            hints.subtype = "security_violation"
            hints.notes.append("SSRF security policy blocked out-of-boundary request.")
            return hints

        return hints
