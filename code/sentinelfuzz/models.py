"""Data contracts and schemas for SentinelFuzz."""

from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from sentinelfuzz.config import LimitsConfig


class TargetKind(str, Enum):
    PYTHON_CLI = "python-cli"
    NATIVE_CLI = "native-cli"
    GENERIC_CLI = "generic-cli"
    HTTP_API = "http-api"


class InputMode(str, Enum):
    STDIN = "stdin"
    FILE = "file"
    ARGV = "argv"


class ScanStatus(str, Enum):
    FOUND = "FOUND"
    NEEDS_CONFIG = "NEEDS_CONFIG"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


class FindingKind(str, Enum):
    SANITIZER_FINDING = "SANITIZER_FINDING"
    NATIVE_EXCEPTION = "NATIVE_EXCEPTION"
    CRASH_SIGNAL = "CRASH_SIGNAL"
    PYTHON_EXCEPTION = "PYTHON_EXCEPTION"
    HANG = "HANG"
    RESOURCE_LIMIT = "RESOURCE_LIMIT"
    NONZERO_EXIT = "NONZERO_EXIT"
    ENVIRONMENT_ERROR = "ENVIRONMENT_ERROR"
    HARNESS_ERROR = "HARNESS_ERROR"
    HTTP_5XX = "HTTP_5XX"


class TargetSpec(BaseModel):
    """Specification for launching and testing a target software component."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    target_id: str
    kind: TargetKind
    root: Path
    entrypoint: Path
    argv_template: List[str]
    input_mode: InputMode = InputMode.STDIN
    cwd: Optional[Path] = None
    env_allowlist: List[str] = Field(default_factory=list)
    platforms: List[str] = Field(default_factory=lambda: ["linux", "windows", "darwin"])
    build_id: Optional[str] = None
    source_sha256: Optional[str] = None
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    seeds: List[Path] = Field(default_factory=list)
    probe_confidence: float = 1.0
    notes: str = ""


class Candidate(BaseModel):
    """Candidate target found during scanning."""

    target_id: str
    kind: TargetKind
    status: ScanStatus
    spec: Optional[TargetSpec] = None
    reason: str = ""
    diagnostics: List[str] = Field(default_factory=list)


class TestCase(BaseModel):
    """A test case generated for target execution."""

    __test__ = False

    case_id: str
    target_id: str
    seed_id: Optional[str] = None
    parent_id: Optional[str] = None
    mutation_operator: Optional[str] = None
    rng_seed: Optional[int] = None
    payload: bytes
    payload_sha256: str
    payload_size: int
    input_mode: InputMode = InputMode.STDIN
    generated_by: str = "generator"
    creation_time: float


class ExecutionResult(BaseModel):
    """Execution evidence and process accounting from running a test case."""

    run_id: str
    case_id: str
    target_id: str
    start_time: float
    end_time: float
    wall_ms: float
    peak_rss_bytes: int = 0
    cpu_ms: float = 0.0
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    exit_code: Optional[int] = None
    signal_code: Optional[int] = None
    exception_code: Optional[int] = None
    timed_out: bool = False
    resource_limit_exceeded: bool = False
    spawn_error: Optional[str] = None
    worker_error: Optional[str] = None
    environment: Dict[str, str] = Field(default_factory=dict)


class Finding(BaseModel):
    """Triaged and deduplicated finding representing an observed bug/crash."""

    finding_id: str
    campaign_id: str
    target_id: str
    kind: FindingKind
    subtype: str = ""
    severity_hint: str = "medium"
    confidence: str = "medium"
    fingerprint_v1: str
    stack_frames: List[Dict[str, Any]] = Field(default_factory=list)
    raw_evidence: Dict[str, Any] = Field(default_factory=dict)
    first_seen: float
    last_seen: float
    occurrences: int = 1
    repro_success: int = 0
    repro_attempts: int = 0
    original_repro_success: int = 0
    original_repro_attempts: int = 0
    minimized_repro_success: int = 0
    minimized_repro_attempts: int = 0
    minimization_status: str = "PENDING"
    original_input_sha256: str = ""
    minimized_input_sha256: Optional[str] = None
    original_payload_path: Optional[str] = None
    minimized_payload_path: Optional[str] = None
    repro_recipe: Dict[str, Any] = Field(default_factory=dict)
    taxonomy_candidates: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)


class CampaignState(BaseModel):
    """Runtime state and statistics for a fuzzing campaign."""

    campaign_id: str
    target_ids: List[str]
    status: str = "PENDING"  # PENDING, RUNNING, STOPPING, STOPPED, COMPLETED, FAILED
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    total_cases: int = 0
    exec_per_sec: float = 0.0
    unique_findings: int = 0
    total_crashes: int = 0
    timeouts: int = 0
    errors: int = 0
