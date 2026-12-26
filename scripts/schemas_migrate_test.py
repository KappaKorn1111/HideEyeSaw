#!/usr/bin/env python3
"""HideEyeSaw schema migration harness (v1 identity migration).

Even while only major version v1 exists, migrations must:
- preserve stable IDs
- preserve sealed evidence hashes when present
- never overwrite the original payload
- produce an audit record
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPAT = ROOT / "tests" / "fixtures" / "compatibility"
OUT = ROOT / "tests" / "migration" / "output"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def identity_migrate(payload: dict) -> tuple[dict, dict]:
    """v1 → v1 identity migration: clone payload, leave original untouched."""
    original = copy.deepcopy(payload)
    migrated = copy.deepcopy(payload)
    audit = {
        "actor_id": "schema-migration-harness",
        "action": "schema.migrate.identity",
        "occurred_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "outcome": "allowed",
        "reason": "v1 identity migration",
        "from_version": payload.get("schema_version"),
        "to_version": payload.get("schema_version"),
        "preserved_id": payload.get("id"),
        "original_digest": sha256_text(json.dumps(original, sort_keys=True, separators=(",", ":"))),
        "migrated_digest": sha256_text(json.dumps(migrated, sort_keys=True, separators=(",", ":"))),
    }
    return migrated, audit


def main() -> int:
    print("+ schemas-migrate: identity migration harness")
    fixtures = sorted(COMPAT.glob("*/v1/*.json"))
    if not fixtures:
        print("ERROR: no compatibility fixtures found", file=sys.stderr)
        return 1

    OUT.mkdir(parents=True, exist_ok=True)
    errors = 0
    for path in fixtures:
        print(f"+ migrate {path.relative_to(ROOT)}")
        before_text = path.read_text(encoding="utf-8")
        data = json.loads(before_text)
        payload = data["payload"]
        original_snapshot = copy.deepcopy(payload)

        migrated, audit = identity_migrate(payload)

        # Original in-memory payload and on-disk fixture must remain unchanged.
        if payload != original_snapshot:
            print(f"ERROR: {path} payload mutated in memory", file=sys.stderr)
            errors += 1
        after_text = path.read_text(encoding="utf-8")
        if after_text != before_text:
            print(f"ERROR: {path} fixture file overwritten", file=sys.stderr)
            errors += 1

        if migrated.get("id") != payload.get("id"):
            print(f"ERROR: {path} migration lost id", file=sys.stderr)
            errors += 1
        if payload.get("sealed_record_hash") is not None:
            if migrated.get("sealed_record_hash") != payload.get("sealed_record_hash"):
                print(f"ERROR: {path} sealed_record_hash not preserved", file=sys.stderr)
                errors += 1

        expected = data.get("expected_migration_result", {})
        if expected.get("preserved_id") != migrated.get("id"):
            print(f"ERROR: {path} expected preserved_id mismatch", file=sys.stderr)
            errors += 1
        if audit.get("preserved_id") != migrated.get("id"):
            print(f"ERROR: {path} audit missing preserved_id", file=sys.stderr)
            errors += 1

        out_name = f"{path.parts[-3]}-{path.stem}-migrated.json"
        out_path = OUT / out_name
        out_path.write_text(
            json.dumps(
                {
                    "fixture_id": data.get("fixture_id"),
                    "audit": audit,
                    "original": original_snapshot,
                    "migrated": migrated,
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

    if errors:
        print(f"schemas-migrate FAILED ({errors} error(s))", file=sys.stderr)
        return 1
    print(f"schemas-migrate OK ({len(fixtures)} fixture(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
