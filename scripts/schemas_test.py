#!/usr/bin/env python3
"""Validate fixtures against HideEyeSaw JSON Schemas (valid must pass, invalid must fail)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

FORMAT_CHECKER = FormatChecker()

ROOT = Path(__file__).resolve().parents[1]


def build_registry() -> Registry:
    registry: Registry = Registry()
    for path in sorted((ROOT / "schemas").rglob("*.schema.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema_id = schema.get("$id")
        if schema_id:
            registry = registry.with_resource(
                schema_id,
                Resource.from_contents(schema, default_specification=DRAFT202012),
            )
    for path in sorted((ROOT / "rules" / "schemas").rglob("*.schema.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        schema_id = schema.get("$id")
        if schema_id:
            registry = registry.with_resource(
                schema_id,
                Resource.from_contents(schema, default_specification=DRAFT202012),
            )
    return registry


def find_schema_for_fixture(fixture: Path) -> Path:
    # schemas/<domain>/v1/fixtures/*.json -> schemas/<domain>/v1/*.schema.json
    # rules/schemas/fixtures/*.json -> rules/schemas/*.schema.json
    if "rules/schemas" in fixture.as_posix() and fixture.parent.name == "fixtures":
        schemas = list((ROOT / "rules" / "schemas").glob("*.schema.json"))
    else:
        domain_dir = fixture.parent.parent  # .../<entity>/v1
        schemas = list(domain_dir.glob("*.schema.json"))
    if len(schemas) != 1:
        raise RuntimeError(f"expected one schema for fixture {fixture}, found {schemas}")
    return schemas[0]


def main() -> int:
    print("+ schemas-test: validating fixtures")
    fixtures = sorted(ROOT.glob("schemas/*/v1/fixtures/*.json"))
    fixtures += sorted((ROOT / "rules" / "schemas" / "fixtures").glob("*.json"))
    if not fixtures:
        print("ERROR: no fixtures found", file=sys.stderr)
        return 1

    registry = build_registry()
    errors = 0
    for fixture in fixtures:
        schema_path = find_schema_for_fixture(fixture)
        print(f"+ {fixture.relative_to(ROOT)} against {schema_path.relative_to(ROOT)}")
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        instance = json.loads(fixture.read_text(encoding="utf-8"))
        try:
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(
                schema, registry=registry, format_checker=FORMAT_CHECKER
            )
            validator.validate(instance)
            valid_ok = True
        except (ValidationError, SchemaError):
            valid_ok = False

        expect_valid = fixture.name.startswith("valid")
        if expect_valid and not valid_ok:
            print(f"ERROR: expected VALID fixture failed: {fixture}", file=sys.stderr)
            errors += 1
        elif not expect_valid and valid_ok:
            print(
                f"ERROR: expected INVALID fixture passed: {fixture}",
                file=sys.stderr,
            )
            errors += 1

    if errors:
        print(f"schemas-test FAILED ({errors} error(s))", file=sys.stderr)
        return 1
    print(f"schemas-test OK ({len(fixtures)} fixture(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
