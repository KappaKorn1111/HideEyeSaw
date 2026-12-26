#!/usr/bin/env python3
"""Validate fixtures against HideEyeSaw JSON Schemas (valid must pass, invalid must fail)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

ROOT = Path(__file__).resolve().parents[1]


def find_schema_for_fixture(fixture: Path) -> Path:
    # schemas/<domain>/fixtures/*.json -> schemas/<domain>/*.schema.json
    # rules/schemas/fixtures/*.json -> rules/schemas/*.schema.json
    if fixture.parts[-3] == "fixtures" and (ROOT / "rules" / "schemas") in fixture.parents:
        schemas = list((ROOT / "rules" / "schemas").glob("*.schema.json"))
    else:
        domain_dir = fixture.parents[1]
        schemas = list(domain_dir.glob("*.schema.json"))
    if len(schemas) != 1:
        raise RuntimeError(f"expected one schema for fixture {fixture}, found {schemas}")
    return schemas[0]


def main() -> int:
    print("+ schemas-test: validating fixtures")
    fixtures = sorted(ROOT.glob("schemas/*/fixtures/*.json"))
    fixtures += sorted((ROOT / "rules" / "schemas" / "fixtures").glob("*.json"))
    if not fixtures:
        print("ERROR: no fixtures found", file=sys.stderr)
        return 1

    errors = 0
    for fixture in fixtures:
        schema_path = find_schema_for_fixture(fixture)
        print(f"+ {fixture.relative_to(ROOT)} against {schema_path.relative_to(ROOT)}")
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        instance = json.loads(fixture.read_text(encoding="utf-8"))
        try:
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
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
