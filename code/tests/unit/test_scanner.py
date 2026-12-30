"""Unit tests for directory scanner and discovery."""

import platform
from pathlib import Path
from sentinelfuzz.models import ScanStatus, TargetKind
from sentinelfuzz.scanner import safe_walk, scan_targets


def test_safe_walk_skips_hidden_and_venv(tmp_path: Path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("dummy", encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("dummy", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "target.py").write_text("print(1)", encoding="utf-8")

    files = list(safe_walk(tmp_path))
    filenames = [f.name for f in files]
    assert "target.py" in filenames
    assert "config" not in filenames
    assert "pyvenv.cfg" not in filenames


def test_scan_targets_manifest_priority(tmp_path: Path):
    manifest = """
schema_version: 1
targets:
  - id: custom_target
    kind: python-cli
    entrypoint: main.py
    argv: ["{python}", "{entrypoint}"]
"""
    (tmp_path / "fuzz-target.yaml").write_text(manifest, encoding="utf-8")
    (tmp_path / "main.py").write_text("pass", encoding="utf-8")
    (tmp_path / "other.py").write_text("pass", encoding="utf-8")

    candidates = scan_targets(tmp_path)
    # When manifest is present, it governs discovery
    target_ids = [c.target_id for c in candidates]
    assert "custom_target" in target_ids
    assert "other" not in target_ids


def test_scan_targets_c_source_needs_config(tmp_path: Path):
    c_file = tmp_path / "vuln.c"
    c_file.write_text("int main() { return 0; }", encoding="utf-8")

    candidates = scan_targets(tmp_path)
    assert len(candidates) == 1
    c = candidates[0]
    assert c.status == ScanStatus.NEEDS_CONFIG
    assert "Requires explicit compilation" in c.reason


def test_scan_targets_elf_on_windows(tmp_path: Path):
    elf_file = tmp_path / "linux_binary"
    elf_file.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

    candidates = scan_targets(tmp_path)
    assert len(candidates) == 1
    c = candidates[0]
    current_os = platform.system().lower()
    if current_os == "windows":
        assert c.status == ScanStatus.UNSUPPORTED
        assert "cannot run directly on windows" in c.reason
    elif current_os == "linux":
        assert c.status == ScanStatus.FOUND
