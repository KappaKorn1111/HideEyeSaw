#!/usr/bin/env python3
"""Validate HideEyeSaw JSON Schema documents are well-formed and loadable."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema.validators import validator_for
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_ROOTS = [
    ROOT / "schemas",
    ROOT / "rules" / "schemas",
]


def load_docs() -> list[tuple[Path, dict]]:
    docs: list[tuple[Path, dict]] = []
    for base in SCHEMA_ROOTS:
        for path in sorted(base.rglob("*.schema.json")):
            docs.append((path, json.loads(path.read_text(encoding="utf-8"))))
    return docs


def main() -> int:
    print("+ schemas-check: loading and compiling JSON Schemas")
    docs = load_docs()
    if not docs:
        print("ERROR: no schema files found", file=sys.stderr)
        return 1

    registry: Registry = Registry()
    for _path, schema in docs:
        schema_id = schema.get("$id")
        if schema_id:
            registry = registry.with_resource(
                schema_id,
                Resource.from_contents(schema, default_specification=DRAFT202012),
            )

    errors = 0
    for path, data in docs:
        print(f"+ checking {path.relative_to(ROOT)}")
        try:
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
            schema_id = data.get("$id")
            if not schema_id or not str(schema_id).startswith("urn:hideeyesaw:schema:"):
                # rules schemas may keep legacy https $id; domain schemas must use URN.
                if "rules/schemas" not in path.as_posix():
                    print(
                        f"ERROR: {path} $id must use urn:hideeyesaw:schema: namespace",
                        file=sys.stderr,
                    )
                    errors += 1
            # Ensure refs resolve by constructing a validator.
            validator_cls(data, registry=registry)
        except Exception as exc:  # noqa: BLE001 - surface any schema load failure
            print(f"ERROR: failed to load {path}: {exc}", file=sys.stderr)
            errors += 1

    if errors:
        print(f"schemas-check FAILED ({errors} error(s))", file=sys.stderr)
        return 1
    print(f"schemas-check OK ({len(docs)} schema(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
