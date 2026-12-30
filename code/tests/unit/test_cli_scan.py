"""Unit tests for SentinelFuzz CLI scan command."""

from pathlib import Path
from typer.testing import CliRunner
from sentinelfuzz.cli import app

runner = CliRunner()


def test_cli_scan_text_output(tmp_path: Path):
    script = tmp_path / "calc.py"
    script.write_text("import sys\nif __name__ == '__main__': pass\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 0
    assert "calc" in result.output
    assert "FOUND" in result.output


def test_cli_scan_json_output(tmp_path: Path):
    script = tmp_path / "calc.py"
    script.write_text("import sys\nif __name__ == '__main__': pass\n", encoding="utf-8")

    result = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert result.exit_code == 0
    assert '"target_id": "calc"' in result.output
    assert '"status": "FOUND"' in result.output


def test_cli_run_command(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # keep the run's artifacts out of the real data directory
    script = tmp_path / "calc.py"
    script.write_text("import sys\nif __name__ == '__main__': data = sys.stdin.read()\n", encoding="utf-8")

    result = runner.invoke(app, ["run", str(tmp_path), "--max-cases", "5", "--budget", "3"])
    assert result.exit_code == 0
    assert "Campaign Summary" in result.output
    assert "COMPLETED" in result.output
