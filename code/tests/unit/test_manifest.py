"""Unit tests for fuzz-target.yaml manifest loading and validation."""

import tempfile
from pathlib import Path
import pytest
from sentinelfuzz.adapters.manifest import load_manifest
from sentinelfuzz.models import InputMode, TargetKind


def test_load_valid_manifest(tmp_path: Path):
    manifest_content = """
schema_version: 1
targets:
  - id: test_py
    kind: python-cli
    entrypoint: app.py
    argv: ["{python}", "{entrypoint}"]
    input_mode: stdin
    timeout_ms: 3000
    memory_mb: 512
"""
    manifest_file = tmp_path / "fuzz-target.yaml"
    manifest_file.write_text(manifest_content, encoding="utf-8")
    
    app_file = tmp_path / "app.py"
    app_file.write_text("print('hello')", encoding="utf-8")

    specs, errors = load_manifest(manifest_file)
    assert len(errors) == 0
    assert len(specs) == 1
    spec = specs[0]
    assert spec.target_id == "test_py"
    assert spec.kind == TargetKind.PYTHON_CLI
    assert spec.input_mode == InputMode.STDIN
    assert spec.limits.timeout_ms == 3000
    assert spec.limits.memory_mb == 512


def test_manifest_path_escape_rejection(tmp_path: Path):
    manifest_content = """
schema_version: 1
targets:
  - id: evil_target
    kind: python-cli
    entrypoint: ../../../evil.py
    argv: ["python", "{entrypoint}"]
"""
    manifest_file = tmp_path / "fuzz-target.yaml"
    manifest_file.write_text(manifest_content, encoding="utf-8")

    specs, errors = load_manifest(manifest_file)
    assert len(specs) == 0
    assert len(errors) == 1
    assert "escapes manifest directory" in errors[0]


def test_manifest_missing_entrypoint(tmp_path: Path):
    manifest_content = """
schema_version: 1
targets:
  - id: missing_target
    kind: python-cli
    entrypoint: nonexistent.py
    argv: ["python", "{entrypoint}"]
"""
    manifest_file = tmp_path / "fuzz-target.yaml"
    manifest_file.write_text(manifest_content, encoding="utf-8")

    specs, errors = load_manifest(manifest_file)
    assert len(specs) == 1
    assert len(errors) == 1
    assert "does not exist on disk" in errors[0]
