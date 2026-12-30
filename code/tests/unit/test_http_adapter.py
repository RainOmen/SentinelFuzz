"""Unit tests for HttpApiAdapter and http_harness security boundaries."""

from pathlib import Path
import pytest

from sentinelfuzz.adapters.http_api import HttpApiAdapter
from sentinelfuzz.adapters.http_harness import (
    SecurityError,
    parse_http_payload,
    validate_loopback_url,
)
from sentinelfuzz.config import LimitsConfig
from sentinelfuzz.models import (
    ExecutionResult,
    FindingKind,
    InputMode,
    TargetKind,
    TargetSpec,
    TestCase,
)


def test_ssrf_validation_permits_loopback():
    """Verify safe loopback URLs are accepted."""
    parsed1 = validate_loopback_url("http://127.0.0.1:8001/todos")
    assert parsed1.port == 8001
    assert parsed1.hostname == "127.0.0.1"

    parsed2 = validate_loopback_url("http://localhost:8080/health")
    assert parsed2.port == 8080


def test_ssrf_validation_rejects_external_hosts_and_dns_rebinding():
    """Verify external public hosts, IPs, and arbitrary domain names are blocked to prevent DNS rebinding."""
    with pytest.raises(SecurityError, match="rejected.*only literal loopback"):
        validate_loopback_url("http://8.8.8.8:8080/test")

    with pytest.raises(SecurityError, match="rejected.*only literal loopback"):
        validate_loopback_url("http://example.com:8080/test")

    # Anti-DNS Rebinding check: arbitrary domain name even if resolving to loopback is blocked
    with pytest.raises(SecurityError, match="rejected.*only literal loopback"):
        validate_loopback_url("http://rebind.localtest.me:8080/test")


def test_ssrf_validation_rejects_cloud_metadata():
    """Verify cloud metadata endpoint is explicitly rejected."""
    with pytest.raises(SecurityError, match="cloud metadata"):
        validate_loopback_url("http://169.254.169.254:80/latest/meta-data/")


def test_ssrf_validation_rejects_prohibited_schemes():
    """Verify non-http schemes are blocked."""
    with pytest.raises(SecurityError, match="Prohibited URL scheme"):
        validate_loopback_url("file:///etc/passwd")

    with pytest.raises(SecurityError, match="Prohibited URL scheme"):
        validate_loopback_url("gopher://127.0.0.1:8001")


def test_ssrf_validation_rejects_privileged_and_out_of_range_ports():
    """Verify privileged and invalid ports are blocked."""
    with pytest.raises(SecurityError, match="outside permitted non-privileged range"):
        validate_loopback_url("http://127.0.0.1:22/")

    with pytest.raises(SecurityError, match="outside permitted non-privileged range"):
        validate_loopback_url("http://127.0.0.1:80/")

    with pytest.raises(SecurityError, match="outside permitted non-privileged range"):
        validate_loopback_url("http://127.0.0.1:70000/")


def test_parse_http_payload_raw_wire_format():
    """Verify parsing RFC HTTP wire format request."""
    raw_http = (
        b"POST /todos HTTP/1.1\r\n"
        b"Host: 127.0.0.1:8001\r\n"
        b"Content-Type: application/json\r\n"
        b"\r\n"
        b'{"title": "Milk", "priority": 1}'
    )
    method, path, headers, body = parse_http_payload(raw_http)
    assert method == "POST"
    assert path == "/todos"
    assert headers.get("Content-Type") == "application/json"
    assert b'"title": "Milk"' in body


def test_parse_http_payload_json_request_spec():
    """Verify parsing JSON request dictionary spec."""
    raw_json = b'{"method": "PUT", "path": "/todos/42", "headers": {"X-Custom": "123"}, "body": "hello"}'
    method, path, headers, body = parse_http_payload(raw_json)
    assert method == "PUT"
    assert path == "/todos/42"
    assert headers.get("X-Custom") == "123"
    assert body == b"hello"


def test_parse_http_payload_raw_body_fallback():
    """Verify raw body defaults to POST /todos with Content-Type application/json."""
    raw_body = b'{"title": "Default Task", "priority": 0}'
    method, path, headers, body = parse_http_payload(raw_body, default_path="/todos")
    assert method == "POST"
    assert path == "/todos"
    assert headers.get("Content-Type") == "application/json"
    assert body == raw_body


def test_http_api_adapter_detect_and_validate(tmp_path: Path):
    """Verify adapter detection of Todo API server file."""
    adapter = HttpApiAdapter()
    todo_dir = tmp_path / "todo_api"
    todo_dir.mkdir()
    server_file = todo_dir / "server.py"
    server_file.write_text("import fastapi\napp = fastapi.FastAPI()\n# Todo API", encoding="utf-8")

    candidates = adapter.detect(tmp_path)
    assert len(candidates) == 1
    c = candidates[0]
    assert c.kind == TargetKind.HTTP_API
    assert c.spec is not None

    errors = adapter.validate(c.spec)
    assert len(errors) == 0


def test_http_api_adapter_encode_and_normalize(tmp_path: Path):
    """Verify adapter case encoding and result normalization."""
    adapter = HttpApiAdapter()
    spec = TargetSpec(
        target_id="todo_api",
        kind=TargetKind.HTTP_API,
        root=tmp_path,
        entrypoint=tmp_path / "server.py",
        argv_template=["http://127.0.0.1:8001"],
        limits=LimitsConfig(timeout_ms=1500),
    )

    case = TestCase(
        case_id="case_001",
        target_id="todo_api",
        payload=b'{"title": "Test", "priority": 0}',
        payload_sha256="fake_sha",
        payload_size=30,
        creation_time=0.0,
    )

    binding = adapter.encode_case(case, spec, tmp_path)
    assert len(binding.temp_files) == 1
    assert binding.temp_files[0].exists()
    assert "--url" in binding.argv
    assert "http://127.0.0.1:8001" in binding.argv
    assert "--timeout" in binding.argv
    assert "1.5" in binding.argv

    # Test normalization of HTTP 500 error
    res_500 = ExecutionResult(
        run_id="run_1",
        case_id="case_001",
        target_id="todo_api",
        start_time=0.0,
        end_time=1.0,
        wall_ms=10.0,
        stderr="[HTTP_STATUS] 500\n[ERROR_TYPE] ZeroDivisionError\nTraceback (most recent call last):\n  File ...\nZeroDivisionError: integer division",
        exit_code=1,
    )
    hints_500 = adapter.normalize_result(res_500)
    assert hints_500.suspected_kind == FindingKind.HTTP_5XX
    assert hints_500.subtype == "500:ZeroDivisionError"

    # Test normalization of timeout
    res_timeout = ExecutionResult(
        run_id="run_2",
        case_id="case_001",
        target_id="todo_api",
        start_time=0.0,
        end_time=1.5,
        wall_ms=1500.0,
        timed_out=True,
    )
    hints_timeout = adapter.normalize_result(res_timeout)
    assert hints_timeout.suspected_kind == FindingKind.HANG


def test_http_500_without_traceback_does_not_synthesize_call_stack():
    """Verify that when server returns HTTP 500 without traceback, no synthetic frames are created and confidence is low."""
    import http.server
    import threading
    import socket

    class NoTracebackHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(500)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Internal Server Error")
        def log_message(self, *args):
            pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    httpd = getattr(http.server, "ThreadingHTTPServer", http.server.HTTPServer)(("127.0.0.1", port), NoTracebackHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        from sentinelfuzz.adapters.http_harness import execute_http_request
        import time
        code, stdout, stderr = 2, "", ""
        for _ in range(20):
            code, stdout, stderr = execute_http_request(f"http://127.0.0.1:{port}", b"test")
            if code != 2:
                break
            time.sleep(0.05)
        assert code == 1
        assert "[NO_TRACEBACK]" in stderr
        assert "http_handler" not in stderr

        from sentinelfuzz.models import ExecutionResult, FindingKind
        from sentinelfuzz.adapters.http_api import HttpApiAdapter
        from sentinelfuzz.detector import classify_result

        res = ExecutionResult(
            run_id="run_1",
            case_id="case_1",
            target_id="test_http",
            start_time=1.0,
            end_time=1.1,
            wall_ms=100.0,
            stdout=stdout,
            stderr=stderr,
            exit_code=1,
        )
        adapter = HttpApiAdapter()
        hints = adapter.normalize_result(res)
        finding = classify_result(res, adapter_hints=hints)
        assert finding is not None
        assert finding.kind == FindingKind.HTTP_5XX
        assert len(finding.stack_frames) == 0
        assert finding.confidence == "low"
        assert finding.severity_hint == "medium"
        assert any("no authentic server traceback" in lim for lim in finding.limitations)
    finally:
        httpd.shutdown()


def test_http_500_with_authentic_traceback_extracts_stack_frames():
    """Verify that authentic server traceback is properly parsed into structured stack frames with high confidence."""
    import http.server
    import threading
    import socket

    class TracebackHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            tb = (
                '{"error": "ZeroDivisionError", "detail": "division by zero", '
                '"traceback": "Traceback (most recent call last):\\n'
                '  File \\\"vulnerable_targets/todo_api/server.py\\\", line 95, in create_todo\\n'
                '    res = 1 / 0\\n'
                'ZeroDivisionError: division by zero"}'
            )
            self.wfile.write(tb.encode("utf-8"))
        def log_message(self, *args):
            pass

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    httpd = getattr(http.server, "ThreadingHTTPServer", http.server.HTTPServer)(("127.0.0.1", port), TracebackHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()

    try:
        from sentinelfuzz.adapters.http_harness import execute_http_request
        import time
        code, stdout, stderr = 2, "", ""
        for _ in range(20):
            code, stdout, stderr = execute_http_request(f"http://127.0.0.1:{port}", b"test")
            if code != 2:
                break
            time.sleep(0.05)
        assert code == 1
        assert "server.py" in stderr
        assert "ZeroDivisionError" in stderr

        from sentinelfuzz.models import ExecutionResult, FindingKind
        from sentinelfuzz.adapters.http_api import HttpApiAdapter
        from sentinelfuzz.detector import classify_result

        res = ExecutionResult(
            run_id="run_1",
            case_id="case_1",
            target_id="test_http",
            start_time=1.0,
            end_time=1.1,
            wall_ms=100.0,
            stdout=stdout,
            stderr=stderr,
            exit_code=1,
        )
        adapter = HttpApiAdapter()
        hints = adapter.normalize_result(res)
        finding = classify_result(res, adapter_hints=hints)
        assert finding is not None
        assert finding.kind == FindingKind.HTTP_5XX
        assert len(finding.stack_frames) > 0
        assert any("server.py" in f.get("file", "") for f in finding.stack_frames)
        assert finding.confidence == "high"
        assert finding.severity_hint == "high"
    finally:
        httpd.shutdown()
