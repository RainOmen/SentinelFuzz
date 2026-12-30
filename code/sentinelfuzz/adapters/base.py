"""Base classes and protocols for target adapters."""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field

from sentinelfuzz.models import (
    Candidate,
    ExecutionResult,
    FindingKind,
    InputMode,
    TargetKind,
    TargetSpec,
    TestCase,
)


class LaunchSpec(BaseModel):
    """Execution parameters prepared by an adapter for the runner."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    argv: List[str]
    cwd: Path
    env: Dict[str, str] = Field(default_factory=dict)
    input_mode: InputMode = InputMode.STDIN
    timeout_ms: int = 2000
    memory_mb: int = 256
    max_output_bytes: int = 64 * 1024


class InputBinding(BaseModel):
    """Concrete input channel payload and arguments bound for a specific test case."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    argv: List[str]
    stdin_bytes: Optional[bytes] = None
    temp_files: List[Path] = Field(default_factory=list)


class EvidenceHints(BaseModel):
    """Adapter-provided interpretation hints for an execution result."""

    suspected_kind: Optional[FindingKind] = None
    subtype: str = ""
    notes: List[str] = Field(default_factory=list)


class TargetAdapter(ABC):
    """Abstract base class for target adapters."""

    @property
    @abstractmethod
    def kind(self) -> TargetKind:
        """The target kind handled by this adapter."""
        pass

    @abstractmethod
    def detect(self, root: Path) -> List[Candidate]:
        """Scan directory and detect candidate targets without side effects."""
        pass

    @abstractmethod
    def validate(self, spec: TargetSpec) -> List[str]:
        """Validate target specification. Returns diagnostic error strings (empty if valid)."""
        pass

    @abstractmethod
    def prepare(self, spec: TargetSpec) -> LaunchSpec:
        """Prepare execution environment and launch parameters."""
        pass

    @abstractmethod
    def encode_case(self, case: TestCase, spec: TargetSpec, temp_dir: Path) -> InputBinding:
        """Encode a test case into argv / stdin / temp file according to spec."""
        pass

    def normalize_result(self, raw: ExecutionResult) -> EvidenceHints:
        """Optional adapter-specific hints for crash classification."""
        return EvidenceHints()
