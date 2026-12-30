"""Unit tests for storage and reporter."""

import json
from pathlib import Path
from sentinelfuzz.models import CampaignState, Finding, FindingKind
from sentinelfuzz.reporter import export_json, export_markdown
from sentinelfuzz.storage import ArtifactStore, SqliteWriter


def test_artifact_store_atomic_put_get(tmp_path: Path):
    store = ArtifactStore(tmp_path)
    data = b"secret_poc_payload_123"

    saved_path = store.put(data)
    assert saved_path.exists()
    assert saved_path.name.endswith(".bin")

    sha = saved_path.stem
    retrieved = store.get(sha)
    assert retrieved == data


def test_sqlite_writer_campaign_and_finding(tmp_path: Path):
    writer = SqliteWriter(tmp_path / "test.db")
    state = CampaignState(
        campaign_id="camp_100",
        target_ids=["t1"],
        status="COMPLETED",
        total_cases=50,
        exec_per_sec=25.0,
        timeouts=1,
    )
    writer.save_campaign(state)

    finding = Finding(
        finding_id="F-0001",
        campaign_id="camp_100",
        target_id="t1",
        kind=FindingKind.PYTHON_EXCEPTION,
        subtype="KeyError",
        fingerprint_v1="fp_12345",
        first_seen=1.0,
        last_seen=2.0,
        occurrences=3,
        repro_success=3,
        repro_attempts=3,
    )
    writer.save_finding(finding)

    retrieved = writer.get_findings_for_campaign("camp_100")
    assert len(retrieved) == 1
    assert retrieved[0].finding_id == "F-0001"
    assert retrieved[0].repro_success == 3


def test_reporter_exports(tmp_path: Path):
    finding = Finding(
        finding_id="F-0001",
        campaign_id="camp_200",
        target_id="test_target",
        kind=FindingKind.PYTHON_EXCEPTION,
        subtype="ValueError",
        fingerprint_v1="fp_val_err",
        first_seen=100.0,
        last_seen=101.0,
        occurrences=2,
        repro_success=3,
        repro_attempts=3,
        original_input_sha256="abc",
        minimized_input_sha256="def",
        taxonomy_candidates=["CWE-20"],
    )

    json_path = tmp_path / "report.json"
    export_json("camp_200", [finding], json_path)
    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["campaign_id"] == "camp_200"
    assert len(data["findings"]) == 1

    md_path = tmp_path / "report.md"
    export_markdown("camp_200", [finding], md_path)
    assert md_path.exists()
    content = md_path.read_text(encoding="utf-8")
    assert "F-0001" in content
    assert "ValueError" in content
    assert "CWE-20" in content
