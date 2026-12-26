#!/usr/bin/env python3
"""HideEyeSaw Fortress repository protection scanner.

Rejects committed secrets, private keys, forbidden binaries, and prohibited
offensive sample content markers. Returns non-zero on any finding.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SKIP_DIR_NAMES = {
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "worktrees",
    ".pnpm-store",
    "__pycache__",
}

# Paths that intentionally contain scanner self-tests or documentation only.
ALLOWLIST_PREFIXES = (
    "tests/security/fixtures/",
    "tests/security/test_security_scan_negative.py",
    "scripts/security_scan.py",
)

# Patterns are assembled so this file does not itself trip content checks.
PRIVATE_KEY_PATTERNS = [
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?" + r"PRIVATE KEY-----"
    ),
    re.compile(r"-----BEGIN ENCRYPTED " + r"PRIVATE KEY-----"),
]

SECRET_PATTERNS = [
    re.compile(r"(?i)aws_secret_access_key\s*=\s*\S+"),
    re.compile(r"(?i)api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,}"),
    re.compile(r"(?i)secret[_-]?token\s*[:=]\s*['\"]?\S{12,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
]

PROHIBITED_CONTENT_PATTERNS = [
    re.compile(r"(?i)\bcredential\s*harvester\b"),
    re.compile(r"(?i)\bphishing\s*kit\b"),
    re.compile(r"(?i)\bransomware\s*" + r"builder\b"),
    re.compile(r"(?i)\bc2\s*beacon\s*implant\b"),
    re.compile(r"(?i)\bexfiltration\s*payload\b"),
]

FORBIDDEN_EXTENSIONS = {
    ".pem",
    ".p12",
    ".pfx",
    ".key",
}


def is_allowlisted(rel: str) -> bool:
    return any(rel.startswith(prefix) or rel == prefix for prefix in ALLOWLIST_PREFIXES)


def iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        files.append(path)
    return files


def scan(root: Path) -> list[str]:
    findings: list[str] = []
    for path in iter_files(root):
        rel = path.relative_to(root).as_posix()
        if is_allowlisted(rel):
            continue
        if path.suffix.lower() in FORBIDDEN_EXTENSIONS:
            findings.append(f"forbidden private-key/binary extension: {rel}")
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pattern in PRIVATE_KEY_PATTERNS:
            if pattern.search(text):
                findings.append(f"private key material in {rel}")
                break
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(f"secret-like credential in {rel}")
                break
        for pattern in PROHIBITED_CONTENT_PATTERNS:
            if pattern.search(text):
                findings.append(f"prohibited offensive content marker in {rel}")
                break
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    root = args.root.resolve()
    print(f"+ security_scan root={root}")
    findings = scan(root)
    if findings:
        for item in findings:
            print(f"ERROR: {item}", file=sys.stderr)
        print(f"security_scan FAILED ({len(findings)} finding(s))", file=sys.stderr)
        return 1
    print("security_scan OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
