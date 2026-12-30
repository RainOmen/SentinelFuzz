"""Educational vulnerable target: Uncontrolled recursion depth.

Deliberately lacks recursion depth termination bounds for security testing education.
DO NOT expose to public networks.
"""

import sys


def unbounded_recursive_sum(n: int) -> int:
    """Recursive accumulator without depth limits, triggers RecursionError on large n."""
    if n <= 0:
        return 0
    return 1 + unbounded_recursive_sum(n - 1)


def main() -> None:
    raw = sys.stdin.read().strip()
    if not raw:
        print("RECURSION_OK:0")
        return

    try:
        n = int(raw)
    except ValueError:
        print(f"RECURSION_NON_NUMERIC:{len(raw)}")
        return

    # Normal small numbers execute fine, e.g. n=5 -> 5
    # Input > 1000 triggers RecursionError (Python default max recursion is 1000)
    result = unbounded_recursive_sum(n)
    print(f"RECURSION_OK:{result}")


if __name__ == "__main__":
    main()
