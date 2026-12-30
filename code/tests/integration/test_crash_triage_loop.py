"""End-to-end integration test for Crash Detection, Triage, 3/3 Replay, ddmin, and Reporting."""

import json
from pathlib import Path
from sentinelfuzz.adapters.python_cli import PythonCLIAdapter
from sentinelfuzz.models import FindingKind, InputMode, TargetKind, TargetSpec
from sentinelfuzz.reporter import export_json, export_markdown
from sentinelfuzz.scheduler import CampaignScheduler


def test_full_crash_triage_and_forensic_closure(tmp_path: Path):
    target_dir = tmp_path / "target_app"
    target_dir.mkdir()
    script = target_dir / "crash_parser.py"

    # Target script crashes with KeyError only if 'TRIGGER_FAIL' is in input
    code = """
import sys
data = sys.stdin.read()
if "TRIGGER_FAIL" in data:
    mapping = {}
    x = mapping["TRIGGER_FAIL"]  # Raises KeyError
sys.stdout.write("OK")
"""
    script.write_text(code, encoding="utf-8")

    spec = TargetSpec(
        target_id="crash_parser",
        kind=TargetKind.PYTHON_CLI,
        root=target_dir,
        entrypoint=script,
        argv_template=["{python}", "{entrypoint}"],
        input_mode=InputMode.STDIN,
    )

    # Place a seed that will mutate and trigger, or include the trigger directly
    seed_file = target_dir / "seed.txt"
    seed_file.write_text("PREFIX_123_TRIGGER_FAIL_SUFFIX_456", encoding="utf-8")
    spec.seeds = [seed_file]

    artifacts_dir = tmp_path / "artifacts"
    scheduler = CampaignScheduler(
        targets=[spec],
        seed=42,
        budget_sec=5.0,
        max_cases=15,
        data_dir=artifacts_dir,
        auto_triage=True,
        auto_reproduce=True,
        auto_minimize=True,
    )

    state = scheduler.run()

    # 1. State assertions
    assert state.total_cases > 0
    assert state.unique_findings == 1
    assert state.total_crashes >= 1

    findings = scheduler.get_findings()
    assert len(findings) == 1
    f = findings[0]

    # 2. Crash Forensic Classification
    assert f.kind == FindingKind.PYTHON_EXCEPTION
    assert f.subtype == "KeyError"
    assert "crash_parser.py" in f.fingerprint_v1 or len(f.fingerprint_v1) == 64

    # 3. 3/3 Replay Stability
    assert f.repro_success == 3
    assert f.repro_attempts == 3

    # 4. ddmin Minimization
    assert f.minimized_payload_path is not None
    min_path = Path(f.minimized_payload_path)
    assert min_path.exists()
    min_bytes = min_path.read_bytes()
    assert b"TRIGGER_FAIL" in min_bytes
    # Must be smaller than original input
    assert len(min_bytes) < len(b"PREFIX_123_TRIGGER_FAIL_SUFFIX_456")

    # 5. SQLite Persistence Verification
    db_findings = scheduler.sqlite_writer.get_findings_for_campaign(state.campaign_id)
    assert len(db_findings) == 1
    assert db_findings[0].fingerprint_v1 == f.fingerprint_v1

    # 6. Report Export Verification
    json_report = export_json(state.campaign_id, findings, artifacts_dir / "report.json")
    assert json_report.exists()
    report_dict = json.loads(json_report.read_text(encoding="utf-8"))
    assert report_dict["total_findings"] == 1
    assert report_dict["findings"][0]["subtype"] == "KeyError"

    md_report = export_markdown(state.campaign_id, findings, artifacts_dir / "report.md")
    assert md_report.exists()
    md_text = md_report.read_text(encoding="utf-8")
    assert "KeyError" in md_text
    assert "3/3" in md_text


def test_repeated_crash_keeps_the_first_evidence(tmp_path: Path, monkeypatch):
    """A crash seen again is only counted: its original input, minimized input and replays belong together."""
    script = tmp_path / "crash.py"
    script.write_text("import sys\nif 'BOOM' in sys.stdin.read():\n    raise KeyError('x')\n", encoding="utf-8")
    first, second = b"aaaa_BOOM_first_and_longer", b"BOOM_2"
    seeds = []
    for i, payload in enumerate((first, second)):
        seeds.append(tmp_path / f"seed{i}")
        seeds[-1].write_bytes(payload)
    spec = TargetSpec(
        target_id="crash", kind=TargetKind.PYTHON_CLI, root=tmp_path, entrypoint=script,
        argv_template=["{python}", "{entrypoint}"], input_mode=InputMode.STDIN, seeds=seeds,
    )
    reported = []
    scheduler = CampaignScheduler(
        targets=[spec], budget_sec=60.0, max_cases=2, data_dir=tmp_path / "artifacts",
        on_finding_found=lambda f: reported.append(f.finding_id),
    )
    state = scheduler.run()

    [finding] = scheduler.get_findings()
    assert finding.occurrences == 2 and state.total_crashes == 2
    assert Path(finding.original_payload_path).read_bytes() == first
    assert len(Path(finding.minimized_payload_path).read_bytes()) < len(first)
    assert finding.last_seen > finding.first_seen
    assert reported == [finding.finding_id]
    assert scheduler.sqlite_writer.get_finding(finding.finding_id).occurrences == 2
