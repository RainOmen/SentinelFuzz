"""Integration test: End-to-end dynamic fuzzing, crash triage, and replay closure for Todo REST API."""

from pathlib import Path
import socket
import sys
import threading
import time
import pytest
import uvicorn

_code_dir = Path(__file__).resolve().parent.parent.parent
if str(_code_dir) not in sys.path:
    sys.path.insert(0, str(_code_dir))

from sentinelfuzz.config import LimitsConfig
from sentinelfuzz.models import FindingKind, InputMode, TargetKind, TargetSpec
from sentinelfuzz.reporter import export_json, export_markdown
from sentinelfuzz.scheduler import CampaignScheduler
from vulnerable_targets.todo_api.server import app, reset_database


def _get_free_port() -> int:
    """Find an available local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def todo_api_server():
    """Start local Todo API server on dynamic loopback port in background thread."""
    reset_database()
    port = _get_free_port()
    config = uvicorn.Config(app=app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config=config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait for server to start listening
    deadline = time.time() + 5.0
    started = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                started = True
                break
        except Exception:
            time.sleep(0.05)

    assert started, f"Failed to start background Todo API server on port {port}"

    yield f"http://127.0.0.1:{port}"

    server.should_exit = True
    thread.join(timeout=3.0)


def test_todo_api_end_to_end_fuzzing_and_repro(todo_api_server, tmp_path: Path):
    """Verify that SentinelFuzz discovers, triages, reproduces, and reports Todo API 500 bugs."""
    base_url = todo_api_server
    targets_dir = _code_dir / "vulnerable_targets"
    seed_file = targets_dir / "seeds" / "todo_api" / "valid_create.json"

    spec = TargetSpec(
        target_id="todo_api",
        kind=TargetKind.HTTP_API,
        root=targets_dir,
        entrypoint=targets_dir / "todo_api" / "server.py",
        argv_template=[base_url],
        input_mode=InputMode.STDIN,
        cwd=targets_dir,
        seeds=[seed_file],
        limits=LimitsConfig(timeout_ms=2000, memory_mb=256),
        notes="Dynamic test against live Todo API server",
    )

    scheduler = CampaignScheduler(
        targets=[spec],
        data_dir=tmp_path,
        budget_sec=15,
        max_cases=40,
        seed=42,
        auto_triage=True,
        auto_reproduce=True,
        auto_minimize=True,
    )

    state = scheduler.run()
    assert state.status in ("COMPLETED", "STOPPED")
    assert state.total_cases > 0

    findings = scheduler.get_findings()
    assert len(findings) >= 1, "Expected at least one unique HTTP API finding"

    # Find the HTTP 5xx finding
    http_finding = next((f for f in findings if f.kind == FindingKind.HTTP_5XX), None)
    assert http_finding is not None, f"Expected FindingKind.HTTP_5XX, got {[f.kind for f in findings]}"

    # Verify authentic error details
    assert "ZeroDivisionError" in http_finding.subtype or "AttributeError" in http_finding.subtype
    assert len(http_finding.stack_frames) > 0, "Finding must contain parsed call stack frames"

    # Verify frame points to server.py
    frame_files = [f.get("file", "") for f in http_finding.stack_frames]
    assert any("server.py" in ff for ff in frame_files), f"Expected server.py in stack frames, got {frame_files}"

    # Verify 3/3 original input reproduction
    assert http_finding.original_repro_attempts >= 3
    assert http_finding.original_repro_success == http_finding.original_repro_attempts
    assert http_finding.repro_success == http_finding.repro_attempts

    # Verify original payload was saved and exists
    assert http_finding.original_payload_path is not None
    orig_path = Path(http_finding.original_payload_path)
    assert orig_path.exists()
    assert len(orig_path.read_bytes()) > 0

    # Verify forensic report generation
    json_path = tmp_path / "report.json"
    md_path = tmp_path / "report.md"

    export_json(state.campaign_id, findings, json_path)
    export_markdown(state.campaign_id, findings, md_path)

    assert json_path.exists()
    assert md_path.exists()

    md_content = md_path.read_text(encoding="utf-8")
    assert "HTTP_5XX" in md_content
    assert http_finding.finding_id in md_content
    assert "ZeroDivisionError" in md_content or "AttributeError" in md_content
