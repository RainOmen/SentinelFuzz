"""Unit and integration tests for SentinelFuzz Web API and WebSocket streaming."""

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from sentinelfuzz.models import Finding, FindingKind
from sentinelfuzz.web.app import app
from sentinelfuzz.web.events import event_bus
from sentinelfuzz.web.service import service


@pytest.fixture
def client(tmp_path: Path):
    """TestClient fixture configuring isolated artifacts directory."""
    service.data_dir = tmp_path / "artifacts"
    service.data_dir.mkdir(parents=True, exist_ok=True)
    service.sqlite_writer = service.sqlite_writer.__class__(service.data_dir / "sentinelfuzz.sqlite3")
    service.artifact_store = service.artifact_store.__class__(service.data_dir)
    service._schedulers.clear()
    service._threads.clear()

    with TestClient(app) as test_client:
        yield test_client


def test_home_page(client: TestClient):
    """Verify home dashboard renders successfully with HTML."""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "SentinelFuzz" in response.text
    assert "Target Discovery" in response.text


def test_system_info_endpoint(client: TestClient):
    """Verify system diagnostics endpoint returns platform metadata."""
    response = client.get("/api/system/info")
    assert response.status_code == 200
    data = response.json()
    assert "platform" in data
    assert "os" in data
    assert "python_version" in data


def test_targets_scan_endpoint(client: TestClient):
    """Verify directory scanner discovers targets over REST API."""
    target_dir = Path("vulnerable_targets").resolve()
    response = client.get(f"/api/targets?path={target_dir}")
    assert response.status_code == 200
    candidates = response.json()
    assert isinstance(candidates, list)
    assert len(candidates) >= 1
    found = [c for c in candidates if c["status"] == "FOUND"]
    assert len(found) >= 1


def test_targets_scan_not_found(client: TestClient):
    """Verify 404 response on non-existent scan path."""
    response = client.get("/api/targets?path=/non/existent/path/12345")
    assert response.status_code == 404


def test_campaign_lifecycle_and_findings(client: TestClient, tmp_path: Path):
    """Verify full REST workflow: create campaign, query, and retrieve findings."""
    target_dir = Path("vulnerable_targets").resolve()

    # 1. Start campaign
    req_body = {
        "target_path": str(target_dir),
        "target_ids": ["recursion_demo"],
        "seed": 42,
        "budget_sec": 5.0,
        "max_cases": 20,
    }
    create_resp = client.post("/api/campaigns", json=req_body)
    assert create_resp.status_code == 200
    camp_data = create_resp.json()
    campaign_id = camp_data["campaign_id"]
    assert camp_data["status"] in ["PENDING", "RUNNING"]

    # 2. Get campaign status
    get_resp = client.get(f"/api/campaigns/{campaign_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["campaign_id"] == campaign_id

    # 3. List campaigns
    list_resp = client.get("/api/campaigns")
    assert list_resp.status_code == 200
    assert any(c["campaign_id"] == campaign_id for c in list_resp.json())

    # 4. Stop campaign
    stop_resp = client.post(f"/api/campaigns/{campaign_id}/stop")
    assert stop_resp.status_code == 200
    assert stop_resp.json()["status"] in ["STOPPING", "STOPPED", "COMPLETED"]

    # 5. Check campaign page
    page_resp = client.get(f"/campaigns/{campaign_id}")
    assert page_resp.status_code == 200
    assert "Live Execution Stream" in page_resp.text


def test_finding_and_artifacts(client: TestClient, tmp_path: Path):
    """Verify finding detail inspection, artifact downloads, and replay."""
    # Seed a synthetic finding
    poc_file = service.data_dir / "sha256" / "dummy_poc.bin"
    poc_file.parent.mkdir(parents=True, exist_ok=True)
    poc_file.write_bytes(b"A" * 100)

    finding = Finding(
        finding_id="F-TEST01",
        campaign_id="camp_test123",
        target_id="py_exception",
        kind=FindingKind.PYTHON_EXCEPTION,
        subtype="KeyError",
        severity_hint="medium",
        confidence="high",
        fingerprint_v1="abc123fingerprint",
        stack_frames=[{"function": "parse_payload", "file": "exception_parser.py", "line": 42}],
        raw_evidence={"stderr": "KeyError: 'data'"},
        first_seen=100.0,
        last_seen=101.0,
        occurrences=3,
        repro_success=3,
        repro_attempts=3,
        original_input_sha256="dummy_orig_sha",
        minimized_input_sha256="dummy_min_sha",
        original_payload_path=str(poc_file),
        minimized_payload_path=str(poc_file),
        repro_recipe={
            "entrypoint": str(Path("vulnerable_targets/python/exception_parser.py").resolve()),
            "cwd": str(Path("vulnerable_targets").resolve()),
            "argv_template": ["{entrypoint}"],
            "input_mode": "stdin",
        },
        taxonomy_candidates=["CWE-754"],
    )
    service.sqlite_writer.save_finding(finding)

    # Inspect finding endpoint
    resp = client.get("/api/findings/F-TEST01")
    assert resp.status_code == 200
    data = resp.json()
    assert data["finding_id"] == "F-TEST01"
    assert data["subtype"] == "KeyError"

    # HTML page
    page_resp = client.get("/findings/F-TEST01")
    assert page_resp.status_code == 200
    assert "KeyError" in page_resp.text

    # Artifact downloads
    orig_resp = client.get("/api/findings/F-TEST01/artifacts/original")
    assert orig_resp.status_code == 200
    assert orig_resp.content == b"A" * 100

    json_resp = client.get("/api/findings/F-TEST01/artifacts/report_json")
    assert json_resp.status_code == 200
    json_data = json.loads(json_resp.content)
    assert json_data["findings"][0]["finding_id"] == "F-TEST01"

    md_resp = client.get("/api/findings/F-TEST01/artifacts/report_md")
    assert md_resp.status_code == 200
    assert "F-TEST01" in md_resp.text

    # Replay execution
    replay_resp = client.post("/api/findings/F-TEST01/replay", json={"attempts": 1})
    assert replay_resp.status_code == 200
    assert "is_stable" in replay_resp.json()


def test_websocket_stream(client: TestClient):
    """Verify WebSocket subscribes and receives streamed campaign events."""
    with client.websocket_connect("/ws/campaigns/camp_stream_test") as ws:
        # Publish an event directly via event_bus
        event_bus.publish(
            event_type="EXEC_TICK",
            data={"total_cases": 42, "exec_per_sec": 120.5, "timeouts": 0},
            campaign_id="camp_stream_test",
        )

        msg = ws.receive_json()
        assert msg["type"] == "EXEC_TICK"
        assert msg["campaign_id"] == "camp_stream_test"
        assert msg["data"]["total_cases"] == 42


def test_campaign_report_downloads(client: TestClient, tmp_path: Path):
    """Verify downloading full campaign reports in JSON and Markdown formats."""
    from sentinelfuzz.models import CampaignState
    state = CampaignState(
        campaign_id="camp_rep_test",
        target_ids=["todo_api"],
        status="COMPLETED",
        total_cases=50,
        unique_findings=1,
    )
    service.sqlite_writer.save_campaign(state)

    poc_file = service.data_dir / "sha256" / "dummy_poc.bin"
    poc_file.parent.mkdir(parents=True, exist_ok=True)
    poc_file.write_bytes(b"B" * 50)

    finding = Finding(
        finding_id="F-REP01",
        campaign_id="camp_rep_test",
        target_id="todo_api",
        kind=FindingKind.HTTP_5XX,
        subtype="ZeroDivisionError",
        severity_hint="high",
        confidence="high",
        fingerprint_v1="rep123fingerprint",
        stack_frames=[{"function": "create_todo", "file": "server.py", "line": 95}],
        raw_evidence={"stderr": "ZeroDivisionError in server.py"},
        first_seen=100.0,
        last_seen=101.0,
        occurrences=1,
        repro_success=3,
        repro_attempts=3,
        original_input_sha256="orig_sha",
        minimized_input_sha256="min_sha",
        original_payload_path=str(poc_file),
        minimized_payload_path=str(poc_file),
        repro_recipe={
            "entrypoint": "vulnerable_targets/todo_api/server.py",
            "cwd": "vulnerable_targets",
            "argv_template": ["http://127.0.0.1:8001"],
            "input_mode": "stdin",
            "kind": "http-api",
        },
        taxonomy_candidates=["CWE-369"],
    )
    service.sqlite_writer.save_finding(finding)

    # 1. Download Campaign JSON report
    resp_json = client.get("/api/campaigns/camp_rep_test/reports/json")
    assert resp_json.status_code == 200
    assert resp_json.headers["content-type"] == "application/json"
    assert 'attachment; filename="report_camp_rep_test.json"' in resp_json.headers["content-disposition"]
    data = json.loads(resp_json.content)
    assert data["campaign_id"] == "camp_rep_test"
    assert len(data["findings"]) == 1
    assert data["findings"][0]["finding_id"] == "F-REP01"

    # 2. Download Campaign Markdown report
    resp_md = client.get("/api/campaigns/camp_rep_test/reports/markdown")
    assert resp_md.status_code == 200
    assert "text/markdown" in resp_md.headers["content-type"]
    assert 'attachment; filename="report_camp_rep_test.md"' in resp_md.headers["content-disposition"]
    assert "SentinelFuzz Forensic Crash Report" in resp_md.text
    assert "F-REP01" in resp_md.text

    # 3. Invalid format returns 400
    resp_invalid = client.get("/api/campaigns/camp_rep_test/reports/pdf")
    assert resp_invalid.status_code == 400

    # 4. Non-existent campaign returns 404
    resp_404 = client.get("/api/campaigns/non_existent/reports/json")
    assert resp_404.status_code == 404


def test_missing_pages_return_404(client: TestClient):
    """Unknown campaign / finding pages render a 404 page instead of a template crash."""
    assert client.get("/findings/F-NOPE").status_code == 404
    assert client.get("/campaigns/camp_nope").status_code == 404
    assert client.post("/api/findings/F-NOPE/replay", json={"attempts": 1}).status_code == 404


def test_request_bounds_are_validated(client: TestClient):
    """Out-of-range campaign / replay parameters are rejected with 422 before any work starts."""
    target_dir = str(Path("vulnerable_targets").resolve())
    bad = [
        {"target_path": target_dir, "budget_sec": 0},
        {"target_path": target_dir, "max_cases": 0},
        {"target_path": target_dir, "max_cases": 10_000_000},
        {"target_path": target_dir, "seed": -1},
        {"target_path": ""},
    ]
    for body in bad:
        assert client.post("/api/campaigns", json=body).status_code == 422, body
    assert client.post("/api/findings/F-ANY/replay", json={"attempts": 1000}).status_code == 422


def test_stop_finished_campaign_keeps_terminal_status(client: TestClient):
    """Stopping a campaign that already finished must not flip it back to STOPPING."""
    target_dir = Path("vulnerable_targets").resolve()
    resp = client.post("/api/campaigns", json={
        "target_path": str(target_dir), "target_ids": ["recursion_demo"], "budget_sec": 5.0, "max_cases": 3,
    })
    cid = resp.json()["campaign_id"]
    service._threads[cid].join(timeout=30)
    final = client.get(f"/api/campaigns/{cid}").json()["status"]
    assert final in ("COMPLETED", "STOPPED", "FAILED")
    assert client.post(f"/api/campaigns/{cid}/stop").json()["status"] == final


def test_websocket_snapshot_on_connect(client: TestClient):
    """A (re)connecting client first receives a SNAPSHOT of persisted campaign metrics."""
    from sentinelfuzz.models import CampaignState
    service.sqlite_writer.save_campaign(CampaignState(
        campaign_id="camp_snap_test", target_ids=["x"], status="COMPLETED", total_cases=7, unique_findings=2,
    ))
    with client.websocket_connect("/ws/campaigns/camp_snap_test") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "SNAPSHOT"
        assert msg["data"]["status"] == "COMPLETED"
        assert msg["data"]["total_cases"] == 7


def test_websocket_rejects_cross_origin(client: TestClient):
    """Cross-site WebSocket hijacking guard: foreign Origin is refused."""
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/campaigns/camp_x", headers={"origin": "http://evil.example"}) as ws:
            ws.receive_json()


def test_finding_page_hex_rows_escape_payload(client: TestClient):
    """PoC hex view renders offset/hex/ASCII rows and HTML-escapes payload bytes."""
    poc_file = service.data_dir / "sha256" / "xss_poc.bin"
    poc_file.parent.mkdir(parents=True, exist_ok=True)
    poc_file.write_bytes(b"<script>alert(1)</script>\x00\xff")
    finding = Finding(
        finding_id="F-HEX01", campaign_id="camp_hex", target_id="t", kind=FindingKind.PYTHON_EXCEPTION,
        subtype="ValueError", severity_hint="medium", confidence="high", fingerprint_v1="fp",
        first_seen=1.0, last_seen=1.0, original_input_sha256="s",
        original_payload_path=str(poc_file), minimized_payload_path=str(poc_file),
    )
    service.sqlite_writer.save_finding(finding)
    page = client.get("/findings/F-HEX01").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "00000010" in page  # second row offset
    assert "3c 73 63 72" in page  # "<scr"


def test_cross_origin_writes_are_refused(client: TestClient):
    """A foreign web page must not be able to drive the unauthenticated local API."""
    evil = {"origin": "http://evil.example"}
    assert client.post("/api/campaigns/camp_x/stop", headers=evil).status_code == 403
    assert client.post("/api/campaigns/camp_x/stop", headers={"origin": "http://testserver"}).status_code == 404


def test_csp_forbids_inline_script_and_pages_comply(client: TestClient):
    """Pages must work under a CSP without 'unsafe-inline': no inline script, handler, or style."""
    import re
    resp = client.get("/")
    csp = resp.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "unsafe-inline" not in csp
    for template in (Path(__file__).parents[2] / "sentinelfuzz" / "web" / "templates").iterdir():
        html = template.read_text(encoding="utf-8")
        assert not re.search(r"\s(on[a-z]+|style)=", html), template.name
        assert not re.search(r"<script(?![^>]*(src=|application/json))", html), template.name


def test_timeline_survives_restart(client: TestClient):
    """Samples and budget are reloaded from disk once the in-memory scheduler is gone."""
    resp = client.post("/api/campaigns", json={
        "target_path": str(Path("vulnerable_targets").resolve()),
        "target_ids": ["exception_parser"], "budget_sec": 20.0, "max_cases": 3,
    })
    cid = resp.json()["campaign_id"]
    service._threads[cid].join(timeout=60)
    before = service.snapshot(cid)
    assert before["samples"]
    # Replay and minimisation periods are measured, one per finding event, in order.
    spans = before["forensics"]
    assert spans and all(0 <= start < end <= 60 for start, end in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    for cache in (service._schedulers, service._timelines, service._configs, service._forensics):
        cache.clear()
    after = service.snapshot(cid)
    assert after["samples"] == before["samples"]
    assert after["forensics"] == spans
    assert after["budget_sec"] == 20.0


@pytest.mark.parametrize("original, minimized", [
    (b'{"title": "Zero Division Task", "priority": 0}', b'{"title": "Zero Disk", "priority": 0}'),
    (b"10000", b"1000"),
    (b"abcabcab", b"cb"),
    ("错误 <b>x</b>".encode(), "误x".encode()),
])
def test_input_diff_rebuilds_both_inputs(original, minimized):
    from sentinelfuzz.web.app import _input_diff
    parts = _input_diff(original, minimized)
    assert "".join(p["text"] for p in parts).encode() == original
    assert "".join(p["text"] for p in parts if p["kept"]).encode() == minimized


@pytest.mark.parametrize("original, minimized", [
    (b"abc", b"abc"), (b"abc", b"cx"), (b"\xff\xfe01", b"\xff"), (b"a" * 5000, b"a"), (b"abc", None),
])
def test_input_diff_declines_what_it_cannot_show_exactly(original, minimized):
    from sentinelfuzz.web.app import _input_diff
    assert _input_diff(original, minimized) is None


def test_timeline_path_rejects_foreign_ids():
    assert service._timeline_path("../../etc/passwd") is None
    assert service._timeline_path("camp_0123456789ab") is not None


def test_home_directory_is_masked_on_screen():
    from sentinelfuzz.web.app import _mask_home
    shown = _mask_home(f'File "{Path.home() / "x" / "server.py"}", line 3')
    assert str(Path.home()) not in shown and "server.py" in shown


def test_evidence_snippet_keeps_exception_message():
    from sentinelfuzz.triage import evidence_snippet
    text = "Traceback\n" + "frame\n" * 5000 + "ValueError: the reason"
    short = evidence_snippet(text, 1000)
    assert short.startswith("Traceback") and short.endswith("ValueError: the reason")
    assert "characters omitted" in short
