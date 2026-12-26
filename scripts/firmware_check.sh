#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "+ firmware-check: validating firmware manifests and metadata"

required=(
  firmware/common/target-manifest.json
  firmware/embedded-linux/target.json
  firmware/microcontroller/target.json
  firmware/boot/hes-devkit.dts
  firmware/boot/mcu-boot.json
  firmware/update/swupdate.defconfig
  firmware/update/sw-description.template.json
)

for path in "${required[@]}"; do
  echo "+ checking $path"
  [[ -f "$path" ]] || { echo "ERROR: missing $path" >&2; exit 1; }
done

python3 - <<'PY'
import json
from pathlib import Path

manifest = json.loads(Path("firmware/common/target-manifest.json").read_text())
assert manifest["product"] == "HideEyeSaw"
assert len(manifest["targets"]) >= 2
for target in ("firmware/embedded-linux/target.json", "firmware/microcontroller/target.json"):
    data = json.loads(Path(target).read_text())
    assert data["target_id"]
    assert data["board"]
boot = json.loads(Path("firmware/boot/mcu-boot.json").read_text())
assert boot["secure_boot"] is True
assert boot["rollback_supported"] is True
update = json.loads(Path("firmware/update/sw-description.template.json").read_text())
assert update["signature_required"] is True
assert update["rollback_required"] is True
print("firmware-check OK")
PY
