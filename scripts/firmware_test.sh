#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "+ firmware-test: verifying build metadata contract"

META="firmware/build/build-metadata.json"
PAYLOAD="firmware/build/rootfs.img"

if [[ ! -f "$META" || ! -f "$PAYLOAD" ]]; then
  echo "+ firmware artifacts missing; running firmware-build first"
  "$ROOT/scripts/firmware_build.sh"
fi

python3 - <<'PY'
import json
import hashlib
from pathlib import Path

meta = json.loads(Path("firmware/build/build-metadata.json").read_text())
required = [
    "toolchain_version",
    "source_revision",
    "configuration",
    "target_architecture",
    "build_timestamp",
    "dependency_versions",
    "output_sha256",
]
missing = [key for key in required if key not in meta or meta[key] in ("", None, {})]
# dependency_versions may be empty only if lockfiles absent; still must be present as object
if "dependency_versions" in meta and not isinstance(meta["dependency_versions"], dict):
    missing.append("dependency_versions-type")
missing = [key for key in required if key not in meta or meta[key] in ("", None)]
if missing:
    raise SystemExit(f"missing metadata fields: {missing}")

payload = Path("firmware/build/rootfs.img").read_bytes()
digest = hashlib.sha256(payload).hexdigest()
if digest != meta["output_sha256"]:
    raise SystemExit(f"payload hash mismatch: meta={meta['output_sha256']} computed={digest}")

assert meta["product"] == "HideEyeSaw"
assert meta["target_architecture"]
print("firmware-test OK")
PY
