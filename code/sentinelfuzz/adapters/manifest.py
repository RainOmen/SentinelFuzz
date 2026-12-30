"""Manifest parser and validator for fuzz-target.yaml configuration."""

from pathlib import Path
import platform
from typing import Any, Dict, List, Tuple
import yaml
from pydantic import BaseModel, Field

from sentinelfuzz.config import LimitsConfig
from sentinelfuzz.models import InputMode, TargetKind, TargetSpec


class ManifestTargetSchema(BaseModel):
    id: str
    kind: TargetKind
    entrypoint: str
    argv: List[str]
    input_mode: InputMode = InputMode.STDIN
    cwd: str = "."
    env_allowlist: List[str] = Field(default_factory=list)
    platforms: List[str] = Field(default_factory=lambda: ["linux", "windows", "darwin"])
    seeds: List[str] = Field(default_factory=list)
    timeout_ms: int = 2000
    memory_mb: int = 256
    max_output_bytes: int = 64 * 1024
    notes: str = ""


class ManifestSchema(BaseModel):
    schema_version: int = 1
    targets: List[ManifestTargetSchema]


def load_manifest(manifest_path: Path) -> Tuple[List[TargetSpec], List[str]]:
    """Parse and strictly validate a fuzz-target.yaml manifest.
    
    Returns (list_of_valid_specs, list_of_error_messages).
    """
    errors: List[str] = []
    specs: List[TargetSpec] = []

    if not manifest_path.exists():
        return [], [f"Manifest file does not exist: {manifest_path}"]

    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except Exception as e:
        return [], [f"Failed to parse YAML manifest {manifest_path}: {e}"]

    if not isinstance(data, dict):
        return [], [f"Invalid manifest root format: expected mapping/dict, got {type(data).__name__}"]

    try:
        manifest = ManifestSchema.model_validate(data)
    except Exception as e:
        return [], [f"Manifest schema validation error in {manifest_path}: {e}"]

    manifest_dir = manifest_path.parent.resolve()

    for item in manifest.targets:
        entrypoint_path = (manifest_dir / item.entrypoint).resolve()
        
        # Enforce boundary: entrypoint must reside within manifest_dir tree
        try:
            entrypoint_path.relative_to(manifest_dir)
        except ValueError:
            errors.append(f"Target '{item.id}': entrypoint '{item.entrypoint}' escapes manifest directory")
            continue

        if not entrypoint_path.exists():
            current_host_os = platform.system().lower()
            if item.platforms and current_host_os not in item.platforms:
                # Compiled binary belongs to an alternate OS and is not expected to exist on this host
                pass
            else:
                errors.append(f"Target '{item.id}': entrypoint file '{item.entrypoint}' does not exist on disk")

        # Resolve cwd
        cwd_path = (manifest_dir / item.cwd).resolve()
        try:
            cwd_path.relative_to(manifest_dir)
        except ValueError:
            errors.append(f"Target '{item.id}': cwd '{item.cwd}' escapes manifest directory")
            cwd_path = manifest_dir

        # Resolve seeds
        seed_paths: List[Path] = []
        for s in item.seeds:
            sp = (manifest_dir / s).resolve()
            if sp.exists():
                if sp.is_file():
                    seed_paths.append(sp)
                elif sp.is_dir():
                    seed_paths.extend([f.resolve() for f in sp.glob("*") if f.is_file()])
            else:
                errors.append(f"Target '{item.id}': seed path '{s}' not found")

        limits = LimitsConfig(
            timeout_ms=item.timeout_ms,
            memory_mb=item.memory_mb,
            max_output_bytes=item.max_output_bytes,
        )

        spec = TargetSpec(
            target_id=item.id,
            kind=item.kind,
            root=manifest_dir,
            entrypoint=entrypoint_path,
            argv_template=item.argv,
            input_mode=item.input_mode,
            cwd=cwd_path,
            env_allowlist=item.env_allowlist,
            platforms=[p.lower() for p in item.platforms],
            limits=limits,
            seeds=seed_paths,
            probe_confidence=1.0,
            notes=item.notes or f"Loaded from manifest {manifest_path.name}",
        )
        specs.append(spec)

    return specs, errors
