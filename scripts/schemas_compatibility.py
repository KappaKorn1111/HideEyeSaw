#!/usr/bin/env python3
"""Check HideEyeSaw schema version compatibility and migration expectations."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SUPPORTED = {"1.0.0"}


def main() -> int:
    print("+ schemas-compatibility: version and unknown-field behavior")
    errors = 0
    schema_files = sorted(ROOT.glob("schemas/*/*.schema.json"))
    schema_files += sorted((ROOT / "rules" / "schemas").glob("*.schema.json"))

    for path in schema_files:
        print(f"+ compatibility {path.relative_to(ROOT)}")
        schema = json.loads(path.read_text(encoding="utf-8"))
        props = schema.get("properties", {})
        version_schema = props.get("schema_version")
        if not version_schema or version_schema.get("const") not in SUPPORTED:
            print(
                f"ERROR: {path} schema_version const must be one of {sorted(SUPPORTED)}",
                file=sys.stderr,
            )
            errors += 1
            continue

        # Unknown fields must be rejected (migration requires explicit version bump).
        if schema.get("additionalProperties") is not False:
            print(f"ERROR: {path} must reject unknown fields", file=sys.stderr)
            errors += 1

        # Build a minimal valid-shaped probe then inject unknown field.
        required = schema.get("required", [])
        probe: dict = {}
        for key in required:
            node = props.get(key, {})
            if key == "schema_version":
                probe[key] = version_schema["const"]
            elif node.get("type") == "string" or "string" in (node.get("type") or []):
                if node.get("pattern") == "^[a-f0-9]{64}$":
                    probe[key] = "a" * 64
                elif node.get("format") == "date-time":
                    probe[key] = "2024-01-01T00:00:00Z"
                elif "enum" in node:
                    probe[key] = node["enum"][0]
                else:
                    probe[key] = "x"
            elif node.get("type") == "integer":
                probe[key] = node.get("minimum", 1)
            elif node.get("type") == "boolean":
                probe[key] = True
            elif node.get("type") == "array":
                probe[key] = ["x"]
            elif node.get("type") == "object":
                nested_required = node.get("required", [])
                nested_props = node.get("properties", {})
                nested: dict = {}
                for nkey in nested_required:
                    nnode = nested_props.get(nkey, {})
                    if "enum" in nnode:
                        nested[nkey] = nnode["enum"][0]
                    elif nnode.get("format") == "date-time":
                        nested[nkey] = "2024-01-01T00:00:00Z"
                    else:
                        nested[nkey] = "x"
                probe[key] = nested
            else:
                probe[key] = "x"

        validator = Draft202012Validator(schema)
        try:
            validator.validate(probe)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: compatibility probe failed for {path}: {exc}", file=sys.stderr)
            errors += 1
            continue

        probe_unknown = dict(probe)
        probe_unknown["__unknown_field__"] = True
        if Draft202012Validator(schema).is_valid(probe_unknown):
            print(
                f"ERROR: {path} accepted unknown field (migration hazard)",
                file=sys.stderr,
            )
            errors += 1

        # Unsupported future version must fail.
        future = dict(probe)
        future["schema_version"] = "9.9.9"
        if Draft202012Validator(schema).is_valid(future):
            print(
                f"ERROR: {path} accepted unsupported schema_version",
                file=sys.stderr,
            )
            errors += 1

    if errors:
        print(f"schemas-compatibility FAILED ({errors} error(s))", file=sys.stderr)
        return 1
    print(f"schemas-compatibility OK ({len(schema_files)} schema(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
