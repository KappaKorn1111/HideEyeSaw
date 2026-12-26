#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "+ security-check: scanning repository for secrets, private keys, and prohibited content"

python3 "$ROOT/scripts/security_scan.py" --root "$ROOT"

echo "+ security-check: running negative tests"
python3 "$ROOT/tests/security/test_security_scan_negative.py"

echo "security-check OK"
