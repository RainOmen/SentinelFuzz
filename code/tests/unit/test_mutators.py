"""Unit tests for mutators and boundary case generator."""

import random
from sentinelfuzz.mutators import boundary_cases, mutate_bytes, mutate_text


def test_boundary_cases_content():
    cases = boundary_cases(b"test")
    assert b"" in cases
    assert b"\x00" in cases
    assert b"2147483647" in cases
    assert b"A" * 128 in cases
    assert b"{" in cases
    # Seed variations included
    assert b"test\x00" in cases
    assert len(cases) > 30


def test_mutate_bytes_properties():
    rng = random.Random(42)
    payload = b"HelloWorld123456"
    max_size = 64

    mutated_set = set()
    for _ in range(50):
        m = mutate_bytes(payload, rng, max_size=max_size)
        assert len(m) <= max_size
        mutated_set.add(m)

    # Must produce stochastic variety
    assert len(mutated_set) > 10


def test_mutate_bytes_empty_input():
    rng = random.Random(42)
    m = mutate_bytes(b"", rng, max_size=32)
    assert len(m) > 0
    assert len(m) <= 32


def test_mutate_text():
    rng = random.Random(42)
    text = "hello world foo bar"
    m = mutate_text(text, rng)
    assert isinstance(m, str)
    assert len(m) > 0
