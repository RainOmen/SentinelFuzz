"""Deterministic boundary case generator and stochastic mutators."""

import random
from typing import List, Optional


def boundary_cases(seed_payload: bytes = b"") -> List[bytes]:
    """Generate deterministic boundary cases covering numbers, lengths, JSON, and encodings."""
    cases: List[bytes] = [
        # Primary vulnerability archetypes (prioritized for rapid boundary coverage)
        b"{\"action\": \"divide\", \"id\": 1, \"divisor\": 0}",  # Python unhandled ZeroDivisionError
        b"10000",                                               # Recursion limit trigger
        b"A" * 128,                                             # Buffer overflow trigger (ASan stack)
        b"a" * 26 + b"!",                                       # ReDoS exponential catastrophic backtracking
        b"PANIC: 1",                                            # Custom exception trigger
        b"{\"title\": \"Task\", \"priority\": 0}",               # HTTP Todo API ZeroDivisionError trigger
        # Empty and minimal
        b"",
        b"\x00",
        b"\n",
        # Whitespace & basic numbers
        b"\r\n",
        b" ",
        b"\t",
        b"0",
        b"1",
        b"-1",
        b"2",
        b"10",
        b"100",
        b"1000",
        b"2000",
        b"5000",
        b"2147483647",
        b"2147483648",
        b"-2147483648",
        b"4294967295",
        b"9223372036854775807",
        # Format strings & path traversal
        b"%s%s%s%s%s%n",
        b"%x%x%x%x",
        b"../../../../etc/passwd",
        b"..\\..\\..\\windows\\system32",
        # Malformed JSON / structured text
        b"{",
        b"}",
        b"{\"key\": ",
        b"{\"key\": null}",
        b"{\"items\": [1, 2, ",
        b"[1, 2, 3]",
        b"true",
        b"null",
        # Long strings for buffer overflow
        b"A" * 32,
        b"A" * 64,
        b"A" * 256,
        b"A" * 512,
        b"A" * 1024,
        b"A" * 4096,
        # ReDoS triggers (catastrophic backtracking)
        b"a" * 15 + b"!",
        b"a" * 20 + b"!",
        b"a" * 25 + b"!",
        b"a" * 30 + b"!",
        # Invalid UTF-8 bytes
        b"\xff\xfe\xfd",
        b"\xc0\xaf",
        b"\xe0\x80\xaf",
        b"\xf0\x80\x80\xaf",
    ]

    if seed_payload:
        # Generate variations around seed
        cases.append(seed_payload + b"\x00")
        cases.append(seed_payload + b"\n")
        cases.append(seed_payload * 2)
        cases.append(seed_payload * 10)
        cases.append(b"A" * 100 + seed_payload)

    return cases


def mutate_bytes(
    payload: bytes,
    rng: random.Random,
    max_size: int = 65536,
    secondary_payload: Optional[bytes] = None,
) -> bytes:
    """Stochastically mutate a byte sequence using AFL-inspired mutation operators."""
    if not payload:
        # If empty, generate random seed
        return bytes([rng.randint(0, 255) for _ in range(rng.randint(1, 16))])

    data = bytearray(payload)
    op = rng.choice([
        "bit_flip",
        "byte_flip",
        "byte_arith",
        "byte_delete",
        "byte_insert",
        "byte_repeat",
        "splice",
    ])

    if op == "bit_flip":
        idx = rng.randrange(len(data))
        bit = rng.randrange(8)
        data[idx] ^= (1 << bit)

    elif op == "byte_flip":
        idx = rng.randrange(len(data))
        data[idx] ^= 0xFF

    elif op == "byte_arith":
        idx = rng.randrange(len(data))
        delta = rng.randint(-16, 16)
        data[idx] = (data[idx] + delta) % 256

    elif op == "byte_delete" and len(data) > 1:
        del_len = min(rng.randint(1, 8), len(data) - 1)
        idx = rng.randrange(len(data) - del_len + 1)
        del data[idx : idx + del_len]

    elif op == "byte_insert" and len(data) < max_size:
        ins_len = min(rng.randint(1, 16), max_size - len(data))
        idx = rng.randrange(len(data) + 1)
        random_bytes = bytearray([rng.randint(0, 255) for _ in range(ins_len)])
        data[idx:idx] = random_bytes

    elif op == "byte_repeat" and len(data) < max_size:
        slice_len = min(rng.randint(1, 16), len(data))
        idx = rng.randrange(len(data) - slice_len + 1)
        sub = data[idx : idx + slice_len]
        repeat_count = min(rng.randint(2, 4), (max_size - len(data)) // len(sub) + 1)
        for _ in range(repeat_count - 1):
            if len(data) + len(sub) <= max_size:
                data.extend(sub)

    elif op == "splice" and secondary_payload and len(secondary_payload) > 0:
        cut1 = rng.randrange(len(data))
        cut2 = rng.randrange(len(secondary_payload))
        spliced = data[:cut1] + secondary_payload[cut2:]
        if len(spliced) <= max_size:
            data = bytearray(spliced)

    return bytes(data[:max_size])


def mutate_text(text: str, rng: random.Random) -> str:
    """Stochastically mutate text string while maintaining string integrity."""
    if not text:
        return "A" * rng.randint(1, 16)

    chars = list(text)
    op = rng.choice(["flip_char", "insert_char", "delete_char", "repeat_word"])

    if op == "flip_char":
        idx = rng.randrange(len(chars))
        chars[idx] = chr((ord(chars[idx]) + rng.randint(1, 10)) % 127 or 32)
    elif op == "insert_char" and len(chars) < 4096:
        idx = rng.randrange(len(chars) + 1)
        chars.insert(idx, chr(rng.randint(32, 126)))
    elif op == "delete_char" and len(chars) > 1:
        idx = rng.randrange(len(chars))
        chars.pop(idx)
    elif op == "repeat_word":
        words = text.split()
        if words:
            w_idx = rng.randrange(len(words))
            words.insert(w_idx, words[w_idx] * 2)
            return " ".join(words)

    return "".join(chars)
