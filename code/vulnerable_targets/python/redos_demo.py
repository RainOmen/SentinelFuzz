"""Educational vulnerable target: ReDoS (Regular Expression Denial of Service).

Deliberately uses a regex vulnerable to catastrophic exponential backtracking.
DO NOT expose to public networks.
"""

import re
import sys

# Vulnerable regex with nested quantifiers: O(2^N) backtracking on non-matching suffix
VULN_PATTERN = re.compile(r"^(a+)+$")


def main() -> None:
    raw = sys.stdin.read().strip()
    if not raw:
        print("REDOS_OK:EMPTY")
        return

    # Normal short matches like "aaaa" complete in microseconds
    # Strings like "aaaaaaaaaaaaaaaaaaaaaaaaa!" hang the process
    match = VULN_PATTERN.match(raw)
    if match:
        print("REDOS_MATCHED")
    else:
        print("REDOS_NO_MATCH")


if __name__ == "__main__":
    main()
