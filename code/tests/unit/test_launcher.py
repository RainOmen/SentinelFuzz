"""Unit tests for SentinelFuzz Windows launcher helper utilities."""

from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import pytest

_code_dir = Path(__file__).resolve().parent.parent.parent
if str(_code_dir) not in sys.path:
    sys.path.insert(0, str(_code_dir))

import launcher
from launcher import (
    find_python,
    ensure_environment,
    check_port_available,
    wait_for_url,
    read_recent_logs,
    open_browser,
    kill_proc_tree,
)


def test_find_python_returns_valid_executable():
    """Verify find_python discovers an existing executable."""
    py = find_python()
    assert Path(py).exists()


def _record_commands(monkeypatch, code_dir: Path, imports_ok: bool) -> list:
    """Point the launcher at code_dir and record its commands instead of running them."""
    commands = []

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        failed = cmd[1] == "-c" and not imports_ok
        return subprocess.CompletedProcess(cmd, 1 if failed else 0, stdout="", stderr="")

    monkeypatch.setattr(launcher, "CODE_DIR", code_dir)
    monkeypatch.setattr(launcher.subprocess, "run", fake_run)
    return commands


def test_ensure_environment_first_run_creates_venv_and_installs(tmp_path, monkeypatch):
    """A fresh clone gets a venv, then the dependencies, without touching the network here."""
    commands = _record_commands(monkeypatch, tmp_path, imports_ok=False)
    py = ensure_environment()
    assert Path(py).is_relative_to(tmp_path / ".venv")
    assert commands[0][1:3] == ["-m", "venv"]
    assert commands[-1][1:4] == ["-m", "pip", "install"]


def test_ensure_environment_ready_installs_nothing(tmp_path, monkeypatch):
    """An existing, working venv is reused as is."""
    venv_py = tmp_path / ".venv" / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    venv_py.parent.mkdir(parents=True)
    venv_py.touch()
    commands = _record_commands(monkeypatch, tmp_path, imports_ok=True)
    assert Path(ensure_environment()) == venv_py
    assert [c[1] for c in commands] == ["-c"]


def test_check_port_available_free_port():
    """Verify check_port_available detects an unbound port as free."""
    # Bind briefly to find a free ephemeral port, then release
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        free_port = s.getsockname()[1]

    is_free, msg = check_port_available(free_port)
    assert is_free is True
    assert "available" in msg.lower()


def test_check_port_available_occupied_port():
    """Verify check_port_available detects an active listening port as occupied."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        busy_port = s.getsockname()[1]

        is_free, msg = check_port_available(busy_port)
        assert is_free is False
        assert "occupied" in msg.lower()


def test_wait_for_url_timeout():
    """Verify wait_for_url returns False within budget for non-listening port."""
    assert wait_for_url("http://127.0.0.1:59999/health", timeout_sec=0.5, step=0.1) is False


def test_read_recent_logs():
    """Verify read_recent_logs properly extracts trailing lines or returns placeholder."""
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as f:
        for i in range(50):
            f.write(f"Line {i}\n")
        f_path = Path(f.name)

    try:
        output = read_recent_logs(f_path, max_lines=5)
        lines = output.splitlines()
        assert len(lines) == 5
        assert lines[-1] == "Line 49"
        assert lines[0] == "Line 45"
    finally:
        f_path.unlink(missing_ok=True)

    non_existent = Path("non_existent_log_file_12345.log")
    assert "no log file" in read_recent_logs(non_existent)


def test_kill_proc_tree_terminates_subprocess():
    """Verify kill_proc_tree cleanly terminates a running subprocess."""
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    assert proc.poll() is None
    kill_proc_tree(proc)
    proc.wait(timeout=3.0)
    assert proc.poll() is not None
