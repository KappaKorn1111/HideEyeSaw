# HideEyeSaw Intake Quarantine

Quarantine is **separate** from trusted evidence vault storage.

## Layout

```text
quarantine/
├── pending/
├── accepted-after-review/
├── rejected/
├── manifests/
└── audit/
```

## Record fields

Every quarantined object records: quarantine ID, intake request ID, source reference, SHA-256 (when safe), size, detected type, reason, triggering rule/limit, timestamp, actor, original artifact relationship, review status, and audit event.

## Reasons

Includes `unsupported_type`, `malformed_*`, `invalid_encoding`, `hash_failure`, size/entry/recursion/memory/timeout limits, `path_traversal`, `unsafe_symlink`, `special_file`, XML policy violations, `encrypted_archive`, `compression_bomb`, `type_mismatch`, `suspicious_structure`, `unauthorized_source`, `missing_provenance`, `integrity_failure`, and `parser_failure`.

## Rules

- Quarantined content is never executed, treated as trusted evidence, auto-exported, or sent to external services  
- Release requires explicit authorization and creates a new audit / chain-of-custody style event  
- Rejection retains the audit record  
- Actions are idempotent and never overwrite a different object  
- If integrity metadata cannot be obtained safely, the input is rejected before storage
