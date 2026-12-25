#!/usr/bin/env python3
"""Negative tests proving the security scanner rejects secrets/keys/prohibited content."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCANNER = ROOT / "scripts" / "security_scan.py"


def run_scan(directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCANNER), "--root", str(directory)],
        check=False,
        capture_output=True,
        text=True,
    )


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main() -> int:
    print("+ negative security tests")
    failures = 0

    # Payload strings are assembled so this source file is not itself a finding
    # when allowlisting is tightened later.
    private_key = "-----BEGIN " + "PRIVATE KEY-----\nABC\n-----END " + "PRIVATE KEY-----\n"
    credential = "aws_secret_access_key=" + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
    prohibited = "This tree includes a " + "ransomware " + "builder prototype.\n"

    cases = [
        ("private-key", "leak.key", private_key),
        ("credential", "creds.txt", credential),
        ("prohibited-content", "notes.md", prohibited),
    ]

    for name, filename, content in cases:
        with tempfile.TemporaryDirectory(prefix=f"hes-sec-{name}-") as tmp:
            target = Path(tmp) / filename
            write(target, content)
            result = run_scan(Path(tmp))
            if result.returncode == 0:
                print(f"ERROR: expected non-zero for {name}", file=sys.stderr)
                print(result.stdout, result.stderr, file=sys.stderr)
                failures += 1
            else:
                print(f"  OK rejected {name} (exit={result.returncode})")

    with tempfile.TemporaryDirectory(prefix="hes-sec-clean-") as tmp:
        write(Path(tmp) / "README.md", "# clean\n")
        result = run_scan(Path(tmp))
        if result.returncode != 0:
            print("ERROR: clean tree unexpectedly failed", file=sys.stderr)
            print(result.stdout, result.stderr, file=sys.stderr)
            failures += 1
        else:
            print("  OK clean tree passed")

    if failures:
        print(f"negative security tests FAILED ({failures})", file=sys.stderr)
        return 1
    print("negative security tests OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
