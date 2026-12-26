# HideEyeSaw Intake Quarantine

Quarantine is separate from the vault. Nothing in it is evidence.

```text
quarantine/
├── pending/                 content awaiting review
├── accepted-after-review/   content released by a reviewer
├── rejected/                content refused by a reviewer
├── manifests/               one record per object
└── audit/                   one custody chain per object
```

Files are readable only by their owner. Content is stored exactly as read, under a new ID, and is never overwritten.

## Reasons

`unsupported_type`, `malformed_input`, `malformed_json`, `malformed_xml`, `malformed_csv`, `malformed_evtx`, `malformed_zip`, `invalid_encoding`, `hash_failure`, `size_limit_exceeded`, `entry_limit_exceeded`, `recursion_limit_exceeded`, `memory_limit_exceeded`, `processing_timeout`, `path_traversal`, `unsafe_symlink`, `special_file`, `unsafe_external_reference`, `external_entity_policy_violation`, `external_dtd_policy_violation`, `encrypted_archive`, `compression_bomb`, `type_mismatch`, `suspicious_structure`, `unauthorized_source`, `missing_provenance`, `integrity_failure`, `parser_failure`, `parser_resource_limit`.

When a limit was the cause, the record names it in `triggered_rule`, and the intake result in `triggered_limit`.

Content that could not be read safely, such as a link, a device, or an oversized file, is rejected and not stored. It appears in the intake result but not in quarantine.

## Review

```json
{
  "command": "release_quarantine",
  "quarantine_root": "/srv/intake/quarantine",
  "quarantine_id": "018f1a2b-3c4d-7000-8000-000000000301",
  "review": {
    "case_id": "CASE-001",
    "actor_id": "reviewer-01",
    "justification": "Source confirmed with the case owner"
  }
}
```

- `case_id` must match the case that authorized the intake. An actor and a justification are required. HideEyeSaw records who reviewed but does not authenticate them; access to the workspace is the real control.
- Before a decision, the content is compared with its recorded SHA-256 and the custody chain is checked.
- A decision is final. Repeating it changes nothing, and reversing it is refused.
- Releasing moves content to `accepted-after-review/`. It becomes evidence only by passing intake again.
- Rejecting keeps the content, record, and custody chain.

## Console

The Evidence page reads the output of `list_quarantine` or `intake_artifact` from a file the operator selects. It shows each refused input with its reason, triggering limit, and review status. The console sends the file nowhere, and does not release or reject anything.
