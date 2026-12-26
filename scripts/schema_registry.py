#!/usr/bin/env python3
"""Shared JSON Schema Draft 2020-12 registry helpers for HideEyeSaw."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[1]


def load_schema_documents() -> list[tuple[Path, dict]]:
    docs: list[tuple[Path, dict]] = []
    for path in sorted((ROOT / "schemas").rglob("*.schema.json")):
        docs.append((path, json.loads(path.read_text(encoding="utf-8"))))
    for path in sorted((ROOT / "rules" / "schemas").rglob("*.schema.json")):
        docs.append((path, json.loads(path.read_text(encoding="utf-8"))))
    return docs


def build_registry(docs: list[tuple[Path, dict]] | None = None) -> Registry:
    docs = docs if docs is not None else load_schema_documents()
    registry: Registry = Registry()
    for _path, schema in docs:
        schema_id = schema.get("$id")
        if not schema_id:
            continue
        registry = registry.with_resource(
            schema_id,
            Resource.from_contents(schema, default_specification=DRAFT202012),
        )
    return registry


def validator_for_schema(schema: dict, registry: Registry | None = None) -> Draft202012Validator:
    registry = registry if registry is not None else build_registry()
    return Draft202012Validator(schema, registry=registry)


def find_entity_schema(entity_dir: Path) -> Path:
    schemas = sorted(entity_dir.glob("*.schema.json"))
    if len(schemas) != 1:
        raise RuntimeError(f"expected one schema in {entity_dir}, found {schemas}")
    return schemas[0]
