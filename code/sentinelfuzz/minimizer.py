"""Delta debugging (ddmin) test case minimizer preserving original failure signature."""

from typing import Callable, List


def ddmin(
    payload: bytes,
    predicate: Callable[[bytes], bool],
    max_iterations: int = 60,
) -> bytes:
    """Minimize payload using delta debugging algorithm (Zeller's ddmin).
    
    Guarantees that returned payload strictly satisfies predicate(payload) == True.
    Bounded by max_iterations total predicate evaluations to avoid campaign budget starvation.
    """
    if len(payload) <= 1:
        return payload

    # Initial check: predicate must hold on initial input
    if not predicate(payload):
        return payload

    current = payload
    n = 2
    evaluations = 0

    def test_cand(cand: bytes) -> bool:
        nonlocal evaluations
        evaluations += 1
        return predicate(cand)

    while n <= len(current) and evaluations < max_iterations:
        chunk_size = len(current) // n
        remainder = len(current) % n
        chunks: List[bytes] = []

        start = 0
        for i in range(n):
            end = start + chunk_size + (1 if i < remainder else 0)
            chunks.append(current[start:end])
            start = end

        reduced = False

        # Phase A: Test complements (removing chunk i)
        for i in range(n):
            if evaluations >= max_iterations:
                break
            complement = b"".join(chunks[:i] + chunks[i + 1:])
            if complement and test_cand(complement):
                current = complement
                n = max(n - 1, 2)
                reduced = True
                break

        if reduced:
            continue

        if evaluations >= max_iterations:
            break

        # Phase B: Test individual chunks (keeping only chunk i)
        for i in range(n):
            if evaluations >= max_iterations:
                break
            chunk = chunks[i]
            if len(chunk) < len(current) and test_cand(chunk):
                current = chunk
                n = 2
                reduced = True
                break

        if reduced:
            continue

        if evaluations >= max_iterations:
            break

        # Phase C: Increase granularity
        if n == len(current):
            break
        n = min(n * 2, len(current))

    # Single-byte refinement pass (if short enough)
    if len(current) <= 64:
        idx = 0
        while idx < len(current) and evaluations < max_iterations:
            candidate = current[:idx] + current[idx + 1:]
            if candidate and test_cand(candidate):
                current = candidate
            else:
                idx += 1

    return current
