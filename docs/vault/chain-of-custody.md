# HideEyeSaw Chain of Custody

Chain-of-custody events are append-only. Each event carries:

- `event_id`, `event_type`, `artifact_id` / `evidence_id`
- `actor_type`, `actor_id`, `action_timestamp`, optional `clock_uncertainty`; the actor type comes from the subject directory, not the caller
- `reason`, optional source/destination references
- `previous_event_hash`, `event_hash` (SHA-256 of canonical JSON preimage)
- `metadata`, `schema_version`

## Event types

`created`, `received`, `imported`, `hashed`, `validated`, `stored`, `verified`, `duplicate_detected`, `accessed`, `exported`, `annotated`, `sealed`, `quarantined`, `released`, `archived`, `integrity_check_passed`, `integrity_check_failed`, `retrieval_failed`, `mutation_rejected`, `deletion_rejected`, `retention_action`.

## Validation

- `validate_chain` detects missing, reordered, duplicated, or altered events.
- Broken chains are reported and quarantined for review.
- Chains are never rewritten automatically.
- `rebuild_read_only_index` rebuilds an index only; it does not mutate history.
- `export_chain_report` produces a machine-readable report.
