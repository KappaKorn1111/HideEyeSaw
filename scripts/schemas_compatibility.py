#!/usr/bin/env python3
"""Check HideEyeSaw schema version compatibility and migration expectations."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[1]
SUPPORTED = {"1.0.0"}
DOMAIN_ENTITIES = {
    "artifact",
    "evidence",
    "detection",
    "timeline-event",
    "case",
    "device",
    "update",
    "job",
    "policy",
}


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


def probe_value(node: dict, key: str) -> object:
    if key == "schema_version":
        return node.get("const", "1.0.0")
    if "$ref" in node:
        ref = node["$ref"]
        if ref.endswith("/schemaVersion"):
            return "1.0.0"
        if ref.endswith("/entityId"):
            return "018f1a2b-3c4d-7000-8000-0000000000aa"
        if ref.endswith("/timestamp"):
            return "2024-01-01T00:00:00Z"
        if ref.endswith("/sha256"):
            return "a" * 64
        if ref.endswith("/confidence"):
            return 0.5
        if ref.endswith("/severity"):
            return "low"
        if ref.endswith("/priority"):
            return "low"
        if ref.endswith("/labels"):
            return {"k": "v"}
        if ref.endswith("/metadata"):
            return {}
        if ref.endswith("/provenance"):
            return {
                "source": "x",
                "method": "y",
                "recorded_at": "2024-01-01T00:00:00Z",
            }
        if ref.endswith("/resourceLimits"):
            return {"timeout_seconds": 1, "max_memory_mb": 1}
        if ref.endswith("/errorObject"):
            return {"code": "e", "message": "m"}
        if ref.endswith("/entityIdList"):
            return ["018f1a2b-3c4d-7000-8000-0000000000aa"]
        return "x"
    if "const" in node:
        return node["const"]
    if "enum" in node:
        return node["enum"][0]
    types = node.get("type")
    if isinstance(types, list):
        types = types[0]
    if types == "string":
        if node.get("pattern") == "^[a-f0-9]{64}$":
            return "a" * 64
        if node.get("format") == "date-time":
            return "2024-01-01T00:00:00Z"
        if node.get("format") == "uuid":
            return "018f1a2b-3c4d-7000-8000-0000000000aa"
        return "x"
    if types == "integer":
        return max(node.get("minimum", 0), 0)
    if types == "number":
        return 0.0
    if types == "boolean":
        return True
    if types == "array":
        items = node.get("items", {"type": "string"})
        if node.get("minItems", 0) == 0 and "minItems" not in node:
            # Prefer one item when list refs are required elsewhere.
            return [probe_value(items, "item")] if items else []
        count = max(node.get("minItems", 0), 1 if node.get("minItems") else 0)
        if count == 0:
            return []
        return [probe_value(items, "item") for _ in range(count)]
    if types == "object":
        nested_required = node.get("required", [])
        nested_props = node.get("properties", {})
        nested: dict = {}
        for nkey in nested_required:
            nested[nkey] = probe_value(nested_props.get(nkey, {"type": "string"}), nkey)
        return nested
    return "x"


def build_probe(schema: dict) -> dict:
    props = schema.get("properties", {})
    required = schema.get("required", [])
    probe: dict = {}
    for key in required:
        probe[key] = probe_value(props.get(key, {}), key)
    # Satisfy detection anyOf that needs at least one non-empty ref list.
    if "source_artifact_ids" in props and not probe.get("source_artifact_ids"):
        probe["source_artifact_ids"] = ["018f1a2b-3c4d-7000-8000-0000000000aa"]
    if "evidence_ids" in props and isinstance(probe.get("evidence_ids"), list):
        if not probe["evidence_ids"] and not probe.get("source_artifact_ids"):
            probe["evidence_ids"] = ["018f1a2b-3c4d-7000-8000-0000000000aa"]
    return probe


def validate_compat_fixture(path: Path, registry: Registry) -> list[str]:
    errors: list[str] = []
    data = json.loads(path.read_text(encoding="utf-8"))
    for key in (
        "fixture_id",
        "description",
        "schema_id",
        "expected_validation",
        "expected_lifecycle_state",
        "expected_migration_result",
        "expected_normalized_output",
        "payload",
    ):
        if key not in data:
            errors.append(f"{path}: missing {key}")
    schema_id = data.get("schema_id")
    payload = data.get("payload")
    if not schema_id or payload is None:
        return errors
    # Resolve schema by $id from registry contents.
    try:
        resource = registry[schema_id]
        schema = resource.contents
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{path}: cannot resolve schema_id {schema_id}: {exc}")
        return errors
    validator = Draft202012Validator(schema, registry=registry)
    is_valid = validator.is_valid(payload)
    if data.get("expected_validation") == "valid" and not is_valid:
        errs = list(validator.iter_errors(payload))
        errors.append(f"{path}: payload failed validation: {errs[0] if errs else 'unknown'}")
    if data.get("expected_lifecycle_state") != payload.get("lifecycle_state"):
        errors.append(f"{path}: lifecycle_state mismatch")
    if data.get("expected_normalized_output") != payload:
        errors.append(f"{path}: normalized output mismatch")
    migration = data.get("expected_migration_result", {})
    if migration.get("preserved_id") != payload.get("id"):
        errors.append(f"{path}: migration must preserve id")
    return errors


def main() -> int:
    print("+ schemas-compatibility: version, unknown-field, and fixture checks")
    errors = 0
    registry = build_registry()
    schema_files = sorted(ROOT.glob("schemas/*/v1/*.schema.json"))
    schema_files += sorted((ROOT / "rules" / "schemas").glob("*.schema.json"))

    seen_entities = set()
    for path in schema_files:
        print(f"+ compatibility {path.relative_to(ROOT)}")
        schema = json.loads(path.read_text(encoding="utf-8"))
        props = schema.get("properties", {})
        version_schema = props.get("schema_version", {})
        version_const = version_schema.get("const")
        if version_const is None and "$ref" in version_schema:
            version_const = "1.0.0"
        if version_const not in SUPPORTED:
            print(
                f"ERROR: {path} schema_version const must be one of {sorted(SUPPORTED)}",
                file=sys.stderr,
            )
            errors += 1
            continue

        if schema.get("additionalProperties") is not False:
            print(f"ERROR: {path} must reject unknown fields", file=sys.stderr)
            errors += 1

        parts = path.relative_to(ROOT).parts
        if len(parts) >= 2 and parts[1] in DOMAIN_ENTITIES:
            seen_entities.add(parts[1])

        # Skip pure shared definitions document for structural probe of domain fields.
        if path.name == "definitions.schema.json":
            continue

        probe = build_probe(schema)
        validator = Draft202012Validator(schema, registry=registry)
        try:
            validator.validate(probe)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: compatibility probe failed for {path}: {exc}", file=sys.stderr)
            errors += 1
            continue

        probe_unknown = dict(probe)
        probe_unknown["__unknown_field__"] = True
        if validator.is_valid(probe_unknown):
            print(
                f"ERROR: {path} accepted unknown field (migration hazard)",
                file=sys.stderr,
            )
            errors += 1

        future = dict(probe)
        # Unsupported major/minor must fail when schema_version is const or ref-const.
        future["schema_version"] = "9.9.9"
        if validator.is_valid(future):
            print(
                f"ERROR: {path} accepted unsupported schema_version",
                file=sys.stderr,
            )
            errors += 1

    missing = DOMAIN_ENTITIES - seen_entities
    if missing:
        print(f"ERROR: missing domain entity schemas: {sorted(missing)}", file=sys.stderr)
        errors += 1

    compat_fixtures = sorted((ROOT / "tests" / "fixtures" / "compatibility").glob("*/v1/*.json"))
    if len(compat_fixtures) < len(DOMAIN_ENTITIES):
        print(
            f"ERROR: expected compatibility fixtures for all entities, found {len(compat_fixtures)}",
            file=sys.stderr,
        )
        errors += 1
    for fixture in compat_fixtures:
        print(f"+ compat-fixture {fixture.relative_to(ROOT)}")
        for err in validate_compat_fixture(fixture, registry):
            print(f"ERROR: {err}", file=sys.stderr)
            errors += 1

    if errors:
        print(f"schemas-compatibility FAILED ({errors} error(s))", file=sys.stderr)
        return 1
    print(
        f"schemas-compatibility OK ({len(schema_files)} schema(s), {len(compat_fixtures)} fixture(s))"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
