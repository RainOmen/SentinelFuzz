"""Unit tests for complete error classification pipeline.

Verifies strict distinction between target software vulnerabilities (HTTP_5XX, HANG)
and harness/infrastructure environment failures (connection refused, SSRF blocked, normal 4xx).
"""

from pathlib import Path
import time
import pytest

from sentinelfuzz.adapters.base import EvidenceHints
from sentinelfuzz.adapters.http_api import HttpApiAdapter
from sentinelfuzz.detector import classify_result
from sentinelfuzz.models import ExecutionResult, FindingKind, TargetKind, TargetSpec, TestCase
from sentinelfuzz.triage import TriageManager


def test_todo_api_unreachable_connection_refused():
    """Verify that connection failure (server down) produces ENVIRONMENT_ERROR, NOT a vulnerability finding."""
    adapter = HttpApiAdapter()
    raw = ExecutionResult(
        run_id="run_conn_err",
        case_id="case_1",
        target_id="todo_api",
        start_time=0.0,
        end_time=0.05,
        wall_ms=50.0,
        exit_code=2,
        stdout="",
        stderr="[CONNECTION_ERROR] Failed to connect to http://127.0.0.1:8001/todos: [WinError 10061] No connection could be made",
    )

    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.ENVIRONMENT_ERROR
    assert hints.subtype == "connection_refused"

    detection = classify_result(raw, hints)
    assert detection.kind == FindingKind.ENVIRONMENT_ERROR
    assert detection.subtype == "connection_refused"
    assert "not a defect or vulnerability" in detection.limitations[0].lower() or "not a vulnerability" in detection.limitations[0].lower()

    # TriageManager must refuse to log an environment failure as a vulnerability finding
    triage = TriageManager()
    spec = TargetSpec(
        target_id="todo_api",
        kind=TargetKind.HTTP_API,
        root=Path("."),
        entrypoint=Path("server.py"),
        argv_template=["http://127.0.0.1:8001"],
    )
    case = TestCase(
        case_id="c1",
        target_id="todo_api",
        payload=b"{}",
        payload_sha256="abc",
        payload_size=2,
        creation_time=time.time(),
    )
    finding = triage.triage_result("camp_1", spec, case, raw, detection)
    assert finding is None, "ENVIRONMENT_ERROR must never be triaged as a vulnerability finding"


def test_todo_api_normal_http_4xx_rejection():
    """Verify that HTTP 400 Bad Request (normal input validation) is classified as normal PASS (kind=None)."""
    adapter = HttpApiAdapter()
    raw = ExecutionResult(
        run_id="run_4xx",
        case_id="case_2",
        target_id="todo_api",
        start_time=0.0,
        end_time=0.02,
        wall_ms=20.0,
        exit_code=0,
        stdout="[HTTP_REQUEST] POST http://127.0.0.1:8001/todos\n[HTTP_STATUS] 400\n[CLIENT_REJECTION] {\"detail\":\"Field 'title' is required\"}",
        stderr="",
    )

    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind is None

    detection = classify_result(raw, hints)
    assert detection.kind is None, "Normal 4xx client input rejection must not produce any Finding"


def test_todo_api_http_500_with_authentic_traceback():
    """Verify that HTTP 500 with authentic server traceback produces high-confidence HTTP_5XX finding."""
    adapter = HttpApiAdapter()
    stderr_content = (
        "[HTTP_STATUS] 500\n"
        "[REQUEST_ID] req_abc123\n"
        "[ERROR_TYPE] ZeroDivisionError\n"
        "Traceback (most recent call last):\n"
        "  File \"vulnerable_targets/todo_api/server.py\", line 141, in create_todo\n"
        "    urgency_weight = 100 // priority\n"
        "ZeroDivisionError: integer division or modulo by zero\n"
        "[RESPONSE_BODY] {\"error\":\"Internal Server Error\"}"
    )
    raw = ExecutionResult(
        run_id="run_500",
        case_id="case_3",
        target_id="todo_api",
        start_time=0.0,
        end_time=0.05,
        wall_ms=50.0,
        exit_code=1,
        stdout="[HTTP_REQUEST] POST http://127.0.0.1:8001/todos\n[REQUEST_ID] req_abc123",
        stderr=stderr_content,
    )

    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.HTTP_5XX
    assert hints.subtype == "500:ZeroDivisionError"

    detection = classify_result(raw, hints)
    assert detection.kind == FindingKind.HTTP_5XX
    assert detection.subtype == "500:ZeroDivisionError"
    assert detection.confidence == "high"
    assert len(detection.stack_frames) > 0
    assert any("server.py" in f.get("file", "") for f in detection.stack_frames)


def test_todo_api_http_500_without_traceback_fallback():
    """Verify that HTTP 500 without traceback produces low-confidence HTTP_5XX without synthesized stack."""
    adapter = HttpApiAdapter()
    stderr_content = (
        "[HTTP_STATUS] 500\n"
        "[REQUEST_ID] req_no_tb\n"
        "[NO_TRACEBACK] Server returned HTTP 5xx error without stack traceback.\n"
        "[RESPONSE_BODY] 500 Internal Server Error"
    )
    raw = ExecutionResult(
        run_id="run_500_notb",
        case_id="case_4",
        target_id="todo_api",
        start_time=0.0,
        end_time=0.05,
        wall_ms=50.0,
        exit_code=1,
        stdout="[HTTP_REQUEST] POST http://127.0.0.1:8001/todos",
        stderr=stderr_content,
    )

    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.HTTP_5XX

    detection = classify_result(raw, hints)
    assert detection.kind == FindingKind.HTTP_5XX
    assert detection.confidence == "low"
    assert len(detection.stack_frames) == 0, "Must NOT synthesize synthetic stack frames when traceback is missing"


def test_todo_api_http_request_timeout():
    """Verify that HTTP request timeout produces HANG with http_timeout subtype."""
    adapter = HttpApiAdapter()
    raw = ExecutionResult(
        run_id="run_timeout",
        case_id="case_5",
        target_id="todo_api",
        start_time=0.0,
        end_time=2.0,
        wall_ms=2000.0,
        exit_code=3,
        timed_out=True,
        stdout="[HTTP_REQUEST] POST http://127.0.0.1:8001/todos",
        stderr="[TIMEOUT_ERROR] Request to http://127.0.0.1:8001/todos timed out (2.0s).",
    )

    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.HANG
    assert hints.subtype == "http_timeout"

    detection = classify_result(raw, hints)
    assert detection.kind == FindingKind.HANG


def test_todo_api_ssrf_security_block():
    """Verify that SSRF guard block produces ENVIRONMENT_ERROR, not target crash."""
    adapter = HttpApiAdapter()
    raw = ExecutionResult(
        run_id="run_ssrf",
        case_id="case_6",
        target_id="todo_api",
        start_time=0.0,
        end_time=0.01,
        wall_ms=10.0,
        exit_code=4,
        stdout="",
        stderr="SECURITY_ERROR: Target host '169.254.169.254' rejected. Access to cloud metadata addresses is strictly prohibited.",
    )

    hints = adapter.normalize_result(raw)
    assert hints.suspected_kind == FindingKind.ENVIRONMENT_ERROR
    assert hints.subtype == "security_violation"

    detection = classify_result(raw, hints)
    assert detection.kind == FindingKind.ENVIRONMENT_ERROR
