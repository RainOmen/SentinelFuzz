"""HTTP client harness for executing sandboxed HTTP fuzzing test cases.

Enforces strict loopback SSRF isolation, parses raw RFC HTTP, JSON, or raw body payloads,
executes dynamic HTTP requests with timeout/watchdog, and extracts authentic server error
evidence (traceback, request ID, status code).
"""

import argparse
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import uuid


class SecurityError(Exception):
    """Raised when an SSRF or boundary violation is detected."""
    pass


def validate_loopback_url(url: str) -> urllib.parse.SplitResult:
    """Validate that the target URL is strictly a safe local loopback HTTP endpoint."""
    parsed = urllib.parse.urlsplit(url)

    if parsed.scheme.lower() != "http":
        raise SecurityError(f"Prohibited URL scheme '{parsed.scheme}'. Only local 'http' is permitted.")

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise SecurityError("URL is missing hostname.")

    # Disallow known cloud metadata IP / DNS names
    if hostname in ("169.254.169.254", "metadata.google.internal", "instance-data"):
        raise SecurityError("Access to cloud metadata addresses is strictly prohibited.")

    # Anti-DNS Rebinding: Reject any non-literal domain name other than 'localhost'
    is_literal_loopback = False
    if hostname in ("localhost", "localhost."):
        is_literal_loopback = True
    else:
        try:
            ip_obj = ipaddress.ip_address(hostname)
            if ip_obj.is_loopback:
                is_literal_loopback = True
        except ValueError:
            # Not a literal IP address -> reject domain names
            pass

    if not is_literal_loopback:
        raise SecurityError(
            f"Target host '{hostname}' rejected. To prevent DNS rebinding attacks, only literal loopback IPs "
            "(e.g. 127.0.0.1, ::1) or 'localhost' are permitted."
        )

    # Port restriction: must be between 1024 and 65535
    try:
        port = parsed.port
    except ValueError as e:
        raise SecurityError(f"Port outside permitted non-privileged range (1024-65535): {e}")

    if port is None:
        raise SecurityError("Explicit port number (1024-65535) is required for local HTTP target.")
    if not (1024 <= port <= 65535):
        raise SecurityError(f"Port {port} outside permitted non-privileged range (1024-65535).")

    return parsed


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent automatic redirect following to stop open redirect SSRF attacks."""

    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def parse_http_payload(
    payload: bytes,
    default_path: str = "/todos",
) -> Tuple[str, str, Dict[str, str], bytes]:
    """Parse payload into (method, path, headers, body_bytes).
    
    Supports:
    1. Raw RFC HTTP wire format (e.g. 'POST /todos HTTP/1.1\\r\\n...')
    2. JSON request dictionary ({'method': 'POST', 'path': '/todos', 'body': ...})
    3. Raw body bytes (default to POST /todos with Content-Type: application/json)
    """
    raw_text = ""
    try:
        raw_text = payload.decode("utf-8", errors="replace")
    except Exception:
        pass

    # 1. Raw HTTP wire format
    http_methods = ("GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS ")
    for method_prefix in http_methods:
        if raw_text.startswith(method_prefix):
            lines = raw_text.splitlines()
            if lines:
                parts = lines[0].split()
                if len(parts) >= 2:
                    method = parts[0].upper()
                    path = parts[1]
                    headers: Dict[str, str] = {}
                    body_start_idx = len(lines)
                    for idx, line in enumerate(lines[1:], start=1):
                        if not line.strip():
                            body_start_idx = idx + 1
                            break
                        if ":" in line:
                            hname, hval = line.split(":", 1)
                            headers[hname.strip()] = hval.strip()

                    # Extract remainder as raw body
                    body_text = "\n".join(lines[body_start_idx:])
                    return method, path, headers, body_text.encode("utf-8")

    # 2. Structured JSON request definition
    if raw_text.strip().startswith("{") and raw_text.strip().endswith("}"):
        try:
            data = json.loads(raw_text)
            if isinstance(data, dict) and "method" in data and "path" in data:
                method = str(data.get("method", "GET")).upper()
                path = str(data.get("path", default_path))
                headers = dict(data.get("headers", {}))
                body = data.get("body", "")
                if isinstance(body, (dict, list)):
                    body_bytes = json.dumps(body).encode("utf-8")
                    if "Content-Type" not in headers:
                        headers["Content-Type"] = "application/json"
                elif isinstance(body, str):
                    body_bytes = body.encode("utf-8")
                else:
                    body_bytes = str(body).encode("utf-8")
                return method, path, headers, body_bytes
        except Exception:
            pass

    # 3. Raw body fallback: send as POST to default path
    headers = {"Content-Type": "application/json"}
    return "POST", default_path, headers, payload


def execute_http_request(
    base_url: str,
    payload: bytes,
    timeout: float = 2.0,
    max_output_bytes: int = 65536,
) -> Tuple[int, str, str]:
    """Execute a single HTTP request against target URL and return (exit_code, stdout, stderr).
    
    Exit codes:
    0: Success (< 500)
    1: Server 5xx unhandled error / crash
    2: Connection refused / network error
    3: Request timeout
    4: Security / SSRF violation
    """
    try:
        parsed_base = validate_loopback_url(base_url)
    except SecurityError as e:
        return 4, "", f"SECURITY_ERROR: {e}\n"

    method, path, headers, body_bytes = parse_http_payload(payload)

    # Ensure path starts with /
    if not path.startswith("/"):
        path = "/" + path

    # Prevent path escaping full URL
    if "://" in path:
        return 4, "", "SECURITY_ERROR: Path traversal or absolute URL in path is prohibited.\n"

    target_url = f"{parsed_base.scheme}://{parsed_base.netloc}{path}"

    req_id = headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
    headers["X-Request-ID"] = req_id
    if "Host" not in headers:
        headers["Host"] = parsed_base.netloc

    stdout_lines: List[str] = [
        f"[HTTP_REQUEST] {method} {target_url}",
        f"[REQUEST_ID] {req_id}",
    ]
    stderr_lines: List[str] = []

    host = parsed_base.hostname or "127.0.0.1"
    port = parsed_base.port or 80

    # Phase 1: Establish TCP connection (unreachable server caught here within loopback threshold)
    connect_timeout = min(timeout, 0.8)
    conn = http.client.HTTPConnection(host, port, timeout=connect_timeout)
    try:
        conn.connect()
    except (socket.error, ConnectionError, TimeoutError, OSError) as e:
        stderr_lines.append(f"[CONNECTION_ERROR] Failed to connect to {target_url}: {e}")
        return 2, "", "\n".join(stderr_lines)

    if conn.sock:
        conn.sock.settimeout(timeout)

    # Phase 2: Transmit HTTP request and receive response
    try:
        conn.request(
            method=method,
            url=path,
            body=body_bytes if method in ("POST", "PUT", "PATCH") and body_bytes else None,
            headers=headers,
        )
        resp = conn.getresponse()
        status = resp.status
        resp_body = resp.read(max_output_bytes).decode("utf-8", errors="replace")

        if status >= 500:
            stderr_lines.append(f"[HTTP_STATUS] {status}")
            stderr_lines.append(f"[REQUEST_ID] {req_id}")

            err_type = resp.getheader("X-Error-Type") or ""
            tb_str = ""
            try:
                err_json = json.loads(resp_body)
                if isinstance(err_json, dict):
                    err_type = err_type or err_json.get("exception", "")
                    tb_str = err_json.get("traceback", "")
            except Exception:
                pass

            if err_type:
                stderr_lines.append(f"[ERROR_TYPE] {err_type}")

            if tb_str:
                stderr_lines.append(tb_str)
            else:
                stderr_lines.append("[NO_TRACEBACK] Server returned HTTP 5xx error without stack traceback.")

            stderr_lines.append(f"[RESPONSE_BODY] {resp_body[:1024]}")
            return 1, "\n".join(stdout_lines), "\n".join(stderr_lines)

        elif status >= 400:
            stdout_lines.append(f"[HTTP_STATUS] {status}")
            stdout_lines.append(f"[CLIENT_REJECTION] {resp_body[:512]}")
            return 0, "\n".join(stdout_lines), ""
        else:
            stdout_lines.append(f"[HTTP_STATUS] {status}")
            stdout_lines.append(f"[RESPONSE_SNIPPET] {resp_body[:512]}")
            return 0, "\n".join(stdout_lines), ""

    except (socket.timeout, TimeoutError) as e:
        stderr_lines.append(f"[TIMEOUT_ERROR] Request to {target_url} timed out ({timeout}s).")
        return 3, "", "\n".join(stderr_lines)
    except (socket.error, ConnectionError, OSError) as e:
        stderr_lines.append(f"[CONNECTION_ERROR] Failed during communication with {target_url}: {e}")
        return 2, "", "\n".join(stderr_lines)
    except Exception as e:
        stderr_lines.append(f"[HARNESS_ERROR] Unexpected harness exception: {e}")
        return 1, "", "\n".join(stderr_lines)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description="SentinelFuzz HTTP Target Harness")
    parser.add_argument("--url", required=True, help="Target base URL (e.g. http://127.0.0.1:8001)")
    parser.add_argument("--payload", required=True, help="Path to payload file")
    parser.add_argument("--timeout", type=float, default=2.0, help="Request timeout seconds")
    parser.add_argument("--max-bytes", type=int, default=65536, help="Max response bytes")
    args = parser.parse_args()

    payload_path = Path(args.payload)
    if not payload_path.exists():
        sys.stderr.write(f"Payload file does not exist: {args.payload}\n")
        sys.exit(4)

    payload_bytes = payload_path.read_bytes()

    exit_code, stdout, stderr = execute_http_request(
        base_url=args.url,
        payload=payload_bytes,
        timeout=args.timeout,
        max_output_bytes=args.max_bytes,
    )

    if stdout:
        sys.stdout.write(stdout + "\n")
        sys.stdout.flush()
    if stderr:
        sys.stderr.write(stderr + "\n")
        sys.stderr.flush()

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
