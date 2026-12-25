#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "+ firmware-size: reporting firmware artifact sizes"

PAYLOAD="firmware/build/rootfs.img"
if [[ ! -f "$PAYLOAD" ]]; then
  echo "+ firmware payload missing; running firmware-build first"
  "$ROOT/scripts/firmware_build.sh"
fi

SIZE_BYTES="$(wc -c < "$PAYLOAD" | tr -d ' ')"
echo "rootfs.img bytes=$SIZE_BYTES"

# Soft budget for the foundational metadata payload (not a full OS image).
MAX_BYTES=1048576
if (( SIZE_BYTES > MAX_BYTES )); then
  echo "ERROR: firmware payload exceeds size budget ($SIZE_BYTES > $MAX_BYTES)" >&2
  exit 1
fi

echo "firmware-size OK"
