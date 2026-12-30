#!/usr/bin/env bash
# Build script for native ASan target (Linux Ubuntu / CI)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${SCRIPT_DIR}/bin"
mkdir -p "${BIN_DIR}"

echo "[*] Compiling overflow_demo with Clang AddressSanitizer..."
clang -O1 -g -fsanitize=address -fno-omit-frame-pointer \
    -o "${BIN_DIR}/overflow_demo" \
    "${SCRIPT_DIR}/overflow_demo.c"

chmod +x "${BIN_DIR}/overflow_demo"
echo "[+] Successfully built ${BIN_DIR}/overflow_demo"
