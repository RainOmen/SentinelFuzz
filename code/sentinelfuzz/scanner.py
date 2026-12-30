"""Directory scanner and target discovery engine."""

import os
import platform
from pathlib import Path
from typing import Generator, List, Optional, Set

from sentinelfuzz.adapters.manifest import load_manifest
from sentinelfuzz.models import Candidate, ScanStatus, TargetSpec
from sentinelfuzz.registry import get_registry


def safe_walk(
    root: Path,
    max_depth: int = 5,
    max_files: int = 2000,
    ignore_dirs: Optional[Set[str]] = None,
) -> Generator[Path, None, None]:
    """Safely traverse directory without following symbolic links, up to max_depth and max_files."""
    if ignore_dirs is None:
        ignore_dirs = {
            ".git",
            ".venv",
            "venv",
            "node_modules",
            "__pycache__",
            ".pytest_cache",
            ".tox",
            "site-packages",
            "artifacts",
        }

    root = root.resolve()
    count = 0

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Calculate current depth relative to root
        rel = Path(dirpath).relative_to(root)
        depth = len(rel.parts)
        if depth >= max_depth:
            dirnames.clear()
            continue

        # Filter out ignored directories in-place
        dirnames[:] = [d for d in dirnames if d not in ignore_dirs and not d.startswith(".")]

        for fname in filenames:
            count += 1
            if count > max_files:
                return
            yield Path(dirpath) / fname


def scan_targets(root: Path) -> List[Candidate]:
    """Scan directory and discover fuzzable software targets.
    
    Priority:
    1. fuzz-target.yaml manifest in root (highest priority)
    2. Static adapter discovery for Python CLI and native binaries
    """
    root = root.resolve()
    candidates: List[Candidate] = []
    current_os = platform.system().lower()

    if not root.exists() or not root.is_dir():
        return [
            Candidate(
                target_id="invalid_root",
                kind="generic-cli",  # type: ignore
                status=ScanStatus.ERROR,
                reason=f"Scan root path does not exist or is not a directory: {root}",
            )
        ]

    # Check for fuzz-target.yaml manifest in root
    manifest_file = root / "fuzz-target.yaml"
    if manifest_file.exists() and manifest_file.is_file():
        specs, errors = load_manifest(manifest_file)
        registry = get_registry()

        for spec in specs:
            adapter = registry.get(spec.kind)
            diag: List[str] = []
            if adapter:
                diag = adapter.validate(spec)
            else:
                diag = [f"Unknown target kind: {spec.kind}"]

            # Check OS platform compatibility
            if spec.platforms and current_os not in spec.platforms:
                candidates.append(
                    Candidate(
                        target_id=spec.target_id,
                        kind=spec.kind,
                        status=ScanStatus.UNSUPPORTED,
                        spec=spec,
                        reason=f"Target specifies platforms {spec.platforms}, cannot run directly on {current_os}",
                        diagnostics=[f"Platform mismatch: host={current_os}, target={spec.platforms}"],
                    )
                )
            elif diag:
                candidates.append(
                    Candidate(
                        target_id=spec.target_id,
                        kind=spec.kind,
                        status=ScanStatus.ERROR,
                        spec=spec,
                        reason=f"Target specification failed validation: {'; '.join(diag)}",
                        diagnostics=diag,
                    )
                )
            else:
                candidates.append(
                    Candidate(
                        target_id=spec.target_id,
                        kind=spec.kind,
                        status=ScanStatus.FOUND,
                        spec=spec,
                        reason=f"Verified valid target from manifest ({spec.kind.value})",
                        diagnostics=[],
                    )
                )

        if errors:
            for err in errors:
                candidates.append(
                    Candidate(
                        target_id="manifest_error",
                        kind="generic-cli",  # type: ignore
                        status=ScanStatus.ERROR,
                        reason=err,
                        diagnostics=[err],
                    )
                )

        return candidates

    # If no manifest, fall back to safe static adapter discovery
    registry = get_registry()
    for adapter in registry.list_all():
        detected = adapter.detect(root)
        candidates.extend(detected)

    return candidates
