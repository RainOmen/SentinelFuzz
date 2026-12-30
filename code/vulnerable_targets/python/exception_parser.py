"""Educational vulnerable target: Unhandled exception parser.

Deliberately contains unhandled parsing and key lookups for security testing education.
DO NOT expose to public networks.
"""

import json
import sys


def parse_and_process(data: str) -> None:
    data = data.strip()
    if not data:
        # Empty input is accepted cleanly
        print("EMPTY_OK")
        return

    # Check for structured JSON or line format
    if data.startswith("{"):
        payload = json.loads(data)
        action = payload["action"]  # KeyError if missing action
        item_id = int(payload["id"])  # ValueError if not int
        if action == "divide":
            divisor = int(payload["divisor"])
            result = 1000 // divisor  # ZeroDivisionError if divisor == 0
            print(f"RESULT:{result}")
        else:
            print(f"PROCESSED:{action}:{item_id}")
    else:
        # Key-value line parser
        parts = data.split(":")
        if len(parts) >= 2:
            key, val = parts[0].strip(), parts[1].strip()
            if key == "PANIC":
                raise ValueError(f"Target panic triggered by key: {val}")
            print(f"PARSED:{key}={val}")
        else:
            print(f"RAW:{data}")


def main() -> None:
    raw_input = sys.stdin.read()
    parse_and_process(raw_input)


if __name__ == "__main__":
    main()
