#!/usr/bin/env python3
"""Validate HideEyeSaw JSON Schema documents are well-formed and loadable."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema.validators import validator_for

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_GLOBS = [
    ROOT / "schemas",
    ROOT / "rules" / "schemas",
]


def main() -> int:
    print("+ schemas-check: loading and compiling JSON Schemas")
    schemas: list[Path] = []
    for base in SCHEMA_GLOBS:
        schemas.extend(sorted(base.rglob("*.schema.json")))

    if not schemas:
        print("ERROR: no schema files found", file=sys.stderr)
        return 1

    errors = 0
    for path in schemas:
        print(f"+ checking {path.relative_to(ROOT)}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            validator_cls = validator_for(data)
            validator_cls.check_schema(data)
            if data.get("additionalProperties") is not False:
                print(
                    f"ERROR: {path} must set additionalProperties: false",
                    file=sys.stderr,
                )
                errors += 1
            if "schema_version" not in data.get("properties", {}):
                print(
                    f"ERROR: {path} must define schema_version",
                    file=sys.stderr,
                )
                errors += 1
        except Exception as exc:  # noqa: BLE001 - surface any schema load failure
            print(f"ERROR: failed to load {path}: {exc}", file=sys.stderr)
            errors += 1

    if errors:
        print(f"schemas-check FAILED ({errors} error(s))", file=sys.stderr)
        return 1
    print(f"schemas-check OK ({len(schemas)} schema(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
