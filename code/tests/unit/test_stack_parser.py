"""Unit tests for stack parsing and normalization."""

from sentinelfuzz.stack_parser import normalize_frames, parse_asan_stack, parse_python_traceback


def test_parse_python_traceback():
    traceback_stderr = """
Traceback (most recent call last):
  File "C:\\Users\\user\\app\\main.py", line 42, in process_data
    raise ValueError("invalid token")
ValueError: invalid token
"""
    exc, frames = parse_python_traceback(traceback_stderr)
    assert exc == "ValueError"
    assert len(frames) == 1
    assert frames[0]["file"] == "main.py"
    assert frames[0]["line"] == 42
    assert frames[0]["function"] == "process_data"
    assert frames[0]["is_user_code"] is True

    norm = normalize_frames(frames)
    assert norm == "main.py:process_data"


def test_parse_asan_stack():
    asan_stderr = """
==1234==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd1234
READ of size 4 at 0x7ffd1234 thread T0
    #0 0x401234 in vuln_func /home/user/target/overflow.c:25:5
    #1 0x401567 in main /home/user/target/overflow.c:40:9
"""
    asan_type, frames = parse_asan_stack(asan_stderr)
    assert asan_type == "stack-buffer-overflow"
    assert len(frames) == 2
    assert frames[0]["function"] == "vuln_func"
    assert frames[0]["file"] == "overflow.c"
    assert frames[0]["line"] == 25

    norm = normalize_frames(frames)
    assert norm == "overflow.c:vuln_func->overflow.c:main"
