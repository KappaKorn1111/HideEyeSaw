# HideEyeSaw Schema Versioning

## Contract

- Schemas use JSON Schema Draft 2020-12.
- Stable `$id` namespace: `urn:hideeyesaw:schema:<entity>:v1`.
- Instance field `schema_version` is currently the const `1.0.0`.
- Shared definitions live in `schemas/common/v1/definitions.schema.json` and are referenced by entity schemas (no duplicated shared definitions).

## Compatibility rules

| Change type | Rule |
|---|---|
| Patch | Descriptions/constraint clarifications that do not change meaning |
| Minor | Backward-compatible additive optional fields |
| Major | Breaking changes require a new major schema directory (`v2/`) |

- Existing schemas are never silently rewritten in place for breaking changes.
- Readers reject unsupported major/`schema_version` values with actionable errors.
- Migrations are explicit, tested, preserve stable IDs, and never overwrite the original payload.
- Every migration produces an audit record.
- Sealed evidence hashes must be preserved across migrations.

## Tooling

- `make schemas-check` — compile schemas and verify URN/`additionalProperties`/version markers
- `make schemas-test` — valid fixtures pass, invalid fixtures fail
- `make schemas-compatibility` — unknown-field rejection, unsupported versions, compatibility fixtures
- `make schemas-migrate` — identity migration harness over compatibility fixtures

## Fixtures

Backward-compatibility fixtures live under:

```text
tests/fixtures/compatibility/<entity>/v1/
```

Each fixture includes fixture id, description, schema id, expected validation result, expected normalized output, expected lifecycle state, and expected migration result.
