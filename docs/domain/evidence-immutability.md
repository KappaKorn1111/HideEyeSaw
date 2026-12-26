# Evidence Immutability (Fortress)

Sealed Evidence is an authoritative integrity record. After sealing, HideEyeSaw enforces a hard immutability boundary at **both** the application layer and the persistence layer.

## Seal procedure

1. Canonicalize the complete record (deterministic UTF-8 JSON with sorted keys).
2. Compute SHA-256 `sealed_record_hash`.
3. Store `sealed_at`.
4. Store `previous_seal_hash` when a seal chain exists.
5. Set `lifecycle_state` to `sealed`.
6. Reject all subsequent mutation and deletion attempts.
7. Preserve the original record permanently unless an approved retention policy legally removes the entire collection.
8. Corrections create a **new** Evidence record with `supersedes_id`.
9. The original sealed record remains unchanged and readable for audit.
10. Every mutation/deletion attempt is audit-logged.

## Fields frozen after seal

`id`, `entity_type`, `schema_version`, `artifact_id`, `location`, `observation`, `provenance`, `confidence`, `created_at`, `sealed_at`, `sealed_record_hash`, `previous_seal_hash`.

## Enforcement layers

| Layer | Behavior |
|---|---|
| Application (`core/domain`, `console/src/domain`) | Rejects mutate/delete; writes audit events; no bypass flag |
| Persistence (SQLite triggers) | `BEFORE UPDATE` / `BEFORE DELETE` abort when `lifecycle_state = 'sealed'` |

Administrators, AI agents, jobs, migrations, and background workers **cannot** modify sealed Evidence. The only permitted follow-on operation is controlled archival under an explicitly documented retention policy while preserving integrity hash and audit trail.

## Corrections

```text
sealed Evidence A  --(correct)-->  new Evidence B
                                   B.supersedes_id = A.id
                                   A unchanged
```

## Tests

- Application layer rejects sealed mutation/deletion and records audit events.
- SQLite triggers reject sealed mutation/deletion independently of application checks.
- Correction path creates a new ID and leaves the sealed hash intact.
