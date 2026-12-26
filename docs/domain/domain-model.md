# HideEyeSaw Domain Model

HideEyeSaw’s domain model is the single source of truth for entity shape, validation, persistence boundaries, API contracts, tests, and migrations.

## Entities

| Entity | `entity_type` | Schema `$id` |
|---|---|---|
| Artifact | `artifact` | `urn:hideeyesaw:schema:artifact:v1` |
| Evidence | `evidence` | `urn:hideeyesaw:schema:evidence:v1` |
| Detection | `detection` | `urn:hideeyesaw:schema:detection:v1` |
| TimelineEvent | `timeline_event` | `urn:hideeyesaw:schema:timeline-event:v1` |
| Case | `case` | `urn:hideeyesaw:schema:case:v1` |
| Device | `device` | `urn:hideeyesaw:schema:device:v1` |
| Update | `update` | `urn:hideeyesaw:schema:update:v1` |
| Job | `job` | `urn:hideeyesaw:schema:job:v1` |
| Policy | `policy` | `urn:hideeyesaw:schema:policy:v1` |

Supporting vault schemas (not parallel entity definitions): `chain-of-custody-event`, `vault-encryption`. See `docs/vault/` and ADR 0008.

Supporting policy/authorization schemas (not parallel Policy redefinitions): `authorization-request`, `authorization-decision`, `approval`, `policy-decision-log`. See `docs/policy/` and ADR 0010. Policy `subject`/`resource` are selectors; optional additive fields include `obligations`, `approval_requirement`, `valid_from`, `reason`, and lifecycle `suspended`.

## Common fields

Every entity includes:

- `id` — RFC 9562 UUID (UUIDv7 for newly created entities); immutable
- `entity_type` — immutable discriminator
- `schema_version` — currently `1.0.0`
- `created_at` / `updated_at` — RFC 3339 UTC timestamps
- `lifecycle_state` — explicit enum with enforced transitions
- `labels` — deterministic string key/value map
- `metadata` — non-secret structured object

Unknown fields are rejected (`additionalProperties: false`).

## Implementation map

| Concern | Location |
|---|---|
| JSON Schema Draft 2020-12 | `schemas/<entity>/v1/` + `schemas/common/v1/definitions.schema.json` |
| Rust models / transitions / sealing / SQLite immutability | `core/domain` |
| TypeScript types / boundary validators | `console/src/domain/` |
| Compatibility fixtures | `tests/fixtures/compatibility/<entity>/v1/` |
| Prompt 02 Fortress / SWUpdate contracts | `schemas/fortress-context/v1/`, `schemas/swupdate-manifest/v1/` |

## Identifiers and integrity

- Entity identity is UUID-based and never derived from display names.
- Content integrity uses lowercase SHA-256 (`sha256`, `package_sha256`, `sealed_record_hash`).
- Canonical serialization sorts object keys recursively before hashing.

## Lifecycle

Each entity has a transition table. Illegal transitions are rejected by domain services; callers must not mutate `lifecycle_state` directly outside those services. See `docs/domain/schema-versioning.md` and ADR 0006.
