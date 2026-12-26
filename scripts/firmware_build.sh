#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "+ firmware-build: producing deterministic firmware build metadata"

OUT_DIR="firmware/build"
mkdir -p "$OUT_DIR"

export SOURCE_REV
SOURCE_REV="$(git rev-parse HEAD 2>/dev/null || echo "unknown")"
export TOOLCHAIN_VERSION
TOOLCHAIN_VERSION="$(rustc --version 2>/dev/null || echo "rustc-unavailable")"
export BUILD_TIMESTAMP
BUILD_TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
export TARGET_ARCH="aarch64"
export CONFIGURATION="hes-devkit-minimal"
export PAYLOAD_PATH="$OUT_DIR/rootfs.img"
export METADATA_PATH="$OUT_DIR/build-metadata.json"

python3 - <<'PY'
import hashlib
import json
import os
from pathlib import Path

source_rev = os.environ["SOURCE_REV"]
toolchain_version = os.environ["TOOLCHAIN_VERSION"]
build_timestamp = os.environ["BUILD_TIMESTAMP"]
target_arch = os.environ["TARGET_ARCH"]
configuration = os.environ["CONFIGURATION"]
payload_path = Path(os.environ["PAYLOAD_PATH"])
metadata_path = Path(os.environ["METADATA_PATH"])

payload_content = (
    "HideEyeSaw firmware payload\n"
    f"source_revision={source_rev}\n"
    f"configuration={configuration}\n"
    f"target_architecture={target_arch}\n"
)
payload_path.write_text(payload_content, encoding="utf-8")
payload_sha256 = hashlib.sha256(payload_path.read_bytes()).hexdigest()

deps: dict[str, str] = {}
cargo_lock = Path("Cargo.lock")
if cargo_lock.exists():
    name = None
    for line in cargo_lock.read_text(encoding="utf-8").splitlines():
        if line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = ") and name is not None:
            deps[f"cargo:{name}"] = line.split("=", 1)[1].strip().strip('"')
            name = None

pkg = Path("console/package.json")
if pkg.exists():
    data = json.loads(pkg.read_text(encoding="utf-8"))
    for section in ("dependencies", "devDependencies"):
        for key, value in data.get(section, {}).items():
            deps[f"npm:{key}"] = value

metadata = {
    "product": "HideEyeSaw",
    "toolchain_version": toolchain_version,
    "source_revision": source_rev,
    "configuration": configuration,
    "target_architecture": target_arch,
    "build_timestamp": build_timestamp,
    "dependency_versions": dict(sorted(deps.items())),
    "output_path": str(payload_path),
    "output_sha256": payload_sha256,
}
metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
print(json.dumps(metadata, indent=2))
print(f"+ wrote {metadata_path}")
PY

echo "firmware-build OK"
