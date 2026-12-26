# HideEyeSaw Policy Decision Logs

Every authorization request produces an append-only, hash-chained decision log record.

## Fields

`decision_id`, `request_id`, `correlation_id`, `subject_id`, `subject_type`, `action`, `resource_id`, `resource_type`, `decision`, `reason_code`, `matched_policy_ids`, `policy_versions`, `approval_id`, `requested_scope`, `evaluated_at` (UTC), `evaluation_duration_us`, `enforcement_point`, `failure_code`, `redacted_context_summary`, `previous_log_hash`, `decision_log_hash`, `schema_version`

## Operations

- `record_decision`
- `validate_decision_log`
- `detect_log_tampering`
- `query_decisions`
- `export_decision_log` (authorized and audited)
- `archive_decision_log` (snapshot without deleting live records)

Logs never contain passwords, tokens, private keys, raw evidence, or unnecessary personal data. Denied requests, evaluation errors, approval failures, and AI self-permission attempts are all logged. Records are not rewritten or silently deleted.
