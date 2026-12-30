"""Call stack extraction, normalization, and stable fingerprint helpers."""

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def parse_python_traceback(stderr: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse Python traceback from stderr into exception type and user-code frames."""
    if "Traceback (most recent call last):" not in stderr:
        return "", []

    lines = stderr.splitlines()
    frames: List[Dict[str, Any]] = []
    exception_type = ""

    # Frame pattern: File "...", line 123, in func_name
    frame_re = re.compile(r'^\s*File\s+"([^"]+)",\s*line\s+(\d+),\s*in\s+(.+)$')

    i = 0
    while i < len(lines):
        line = lines[i]
        match = frame_re.match(line)
        if match:
            filepath, lineno_str, func_name = match.groups()
            code_line = ""
            if i + 1 < len(lines) and not lines[i + 1].strip().startswith("File "):
                code_line = lines[i + 1].strip()
                i += 1

            # Filter out standard library or site-packages frames if possible
            is_user = True
            norm_path = filepath.replace("\\", "/").lower()
            if "site-packages" in norm_path or "lib/python" in norm_path or "lib\\python" in norm_path:
                is_user = False

            frames.append({
                "file": Path(filepath.replace("\\", "/")).name,
                "full_path": filepath,
                "line": int(lineno_str),
                "function": func_name.strip(),
                "code": code_line,
                "is_user_code": is_user,
            })
        i += 1

    # Extract final exception line
    for line in reversed(lines):
        line = line.strip()
        if line and ":" in line:
            candidate = line.split(":", 1)[0].strip()
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", candidate):
                exception_type = candidate
                break
        elif line and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", line):
            exception_type = line
            break

    return exception_type, frames


def parse_asan_stack(stderr: str) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse AddressSanitizer/UBSan output into sanitizer error type and stack frames."""
    asan_type = ""
    frames: List[Dict[str, Any]] = []

    type_match = re.search(r"AddressSanitizer:\s*([A-Za-z0-9\-]+)", stderr)
    if type_match:
        asan_type = type_match.group(1).strip()
    elif "UBSan" in stderr or "UndefinedBehaviorSanitizer" in stderr:
        asan_type = "undefined-behavior"

    # Frame pattern: #0 0x7fff in func /path/to/file.c:12:34
    asan_frame_re = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s]+)\s+(?:(.+?):(\d+)(?::\d+)?)?")

    for line in stderr.splitlines():
        line = line.strip()
        match = asan_frame_re.search(line)
        if match:
            func, file_loc, line_no = match.groups()
            file_name = Path(file_loc.replace("\\", "/")).name if file_loc else "unknown"
            frames.append({
                "file": file_name,
                "full_path": file_loc or "",
                "line": int(line_no) if line_no else 0,
                "function": func,
                "code": "",
                "is_user_code": True,
            })

    return asan_type, frames


def normalize_frames(frames: List[Dict[str, Any]], max_frames: int = 5) -> str:
    """Normalize user frames removing ephemeral addresses/paths to produce stable tokens."""
    # Filter to user frames first; fallback to all frames if no user frames detected
    user_frames = [f for f in frames if f.get("is_user_code", True)]
    selected = (user_frames if user_frames else frames)[:max_frames]

    tokens = []
    for f in selected:
        file_name = f.get("file", "unknown")
        func_name = f.get("function", "unknown")
        tokens.append(f"{file_name}:{func_name}")

    return "->".join(tokens)
