"""Unit tests for ddmin delta debugging algorithm."""

from sentinelfuzz.minimizer import ddmin


def test_ddmin_reduces_to_trigger():
    # Target crashes if substring 'CRASH' is present
    def predicate(payload: bytes) -> bool:
        return b"CRASH" in payload

    large_input = b"1234567890ABCDEF" * 10 + b"CRASH" + b"XYZ!@#$%^&*" * 10
    assert len(large_input) > 200

    minimized = ddmin(large_input, predicate)

    assert predicate(minimized) is True
    assert minimized == b"CRASH"


def test_ddmin_preserves_valid_minimal():
    def predicate(payload: bytes) -> bool:
        return payload.startswith(b"EXC")

    minimized = ddmin(b"EXC", predicate)
    assert minimized == b"EXC"
