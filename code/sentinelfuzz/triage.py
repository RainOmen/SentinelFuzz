"""Crash triage, deduplication, and fingerprint hashing."""

import hashlib
from typing import Dict, List, Optional
from sentinelfuzz.detector import Detection
from sentinelfuzz.models import ExecutionResult, Finding, FindingKind, TargetSpec, TestCase


def compute_fingerprint(
    target_id: str,
    kind: FindingKind,
    subtype: str,
    normalized_stack: str,
    stable_token: str = "",
) -> str:
    """Generate deterministic SHA-256 fingerprint for grouping findings by root cause."""
    raw_str = f"{target_id}|{kind.value}|{subtype}|{normalized_stack}|{stable_token}"
    return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()


def evidence_snippet(text: str, limit: int) -> str:
    """Shorten output from the middle: tracebacks put the exception message on the last line."""
    if len(text) <= limit:
        return text
    head = limit // 4
    tail = limit - head
    return f"{text[:head]}\n... [{len(text) - limit} characters omitted] ...\n{text[-tail:]}"


class TriageManager:
    """Manages finding deduplication, clustering, and occurrence tracking."""

    def __init__(self) -> None:
        self._findings_by_fingerprint: Dict[str, Finding] = {}
        self._counter = 0

    def triage_result(
        self,
        campaign_id: str,
        target: TargetSpec,
        case: TestCase,
        result: ExecutionResult,
        detection: Detection,
    ) -> Optional[Finding]:
        """Triage an execution result. Deduplicates against existing findings or creates a new one."""
        if detection.kind is None or detection.kind == FindingKind.ENVIRONMENT_ERROR:
            return None

        fp = compute_fingerprint(
            target_id=target.target_id,
            kind=detection.kind,
            subtype=detection.subtype,
            normalized_stack=detection.normalized_stack,
        )

        if fp in self._findings_by_fingerprint:
            finding = self._findings_by_fingerprint[fp]
            finding.occurrences += 1
            finding.last_seen = result.end_time
            return finding

        self._counter += 1
        finding_id = f"{campaign_id}-F{self._counter:04d}"

        finding = Finding(
            finding_id=finding_id,
            campaign_id=campaign_id,
            target_id=target.target_id,
            kind=detection.kind,
            subtype=detection.subtype,
            severity_hint=detection.severity_hint,
            confidence=detection.confidence,
            fingerprint_v1=fp,
            stack_frames=detection.stack_frames,
            raw_evidence={
                "exit_code": result.exit_code,
                "signal_code": result.signal_code,
                "exception_code": result.exception_code,
                "timed_out": result.timed_out,
                "wall_ms": result.wall_ms,
                "stderr_snippet": evidence_snippet(result.stderr, 8192),
                "stdout_snippet": evidence_snippet(result.stdout, 1024),
            },
            first_seen=result.start_time,
            last_seen=result.end_time,
            occurrences=1,
            original_input_sha256=case.payload_sha256,
            repro_recipe={
                "argv_template": target.argv_template,
                "input_mode": target.input_mode.value,
                "entrypoint": str(target.entrypoint),
                "cwd": str(target.cwd or target.root),
                "root": str(target.root),
                "limits": target.limits.model_dump(),
                "env_allowlist": list(target.env_allowlist),
                "platforms": list(target.platforms),
                "target_id": target.target_id,
                "kind": target.kind.value,
            },
            taxonomy_candidates=detection.cwe_candidates,
            limitations=detection.limitations,
        )

        self._findings_by_fingerprint[fp] = finding
        return finding

    def get_all_findings(self) -> List[Finding]:
        return list(self._findings_by_fingerprint.values())
