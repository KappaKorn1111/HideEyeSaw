# HideEyeSaw Policy Decision Logs

Every authorization request produces an append-only, hash-chained record. That includes unknown subjects, actions and resources, evaluation errors, failed approval attempts and AI self-permission attempts. If the record cannot be written, the request is denied.

## Fields

`schema_version`, `decision_id`, `request_id`, `correlation_id`, `subject_id`, `subject_type`, `action`, `resource_id`, `resource_type`, `decision`, `reason_code`, `matched_policy_ids`, `policy_versions`, `approval_id`, `requested_scope`, `evaluated_at` (UTC), `evaluation_duration_us`, `enforcement_point`, `failure_code`, `redacted_context_summary`, `previous_log_hash`, `decision_log_hash`

`subject_type` and `resource_type` are `unknown` when the request named something the engine does not know.

Records carry identifiers and hashes of parameters, not passwords, tokens, private keys or evidence content.

## Operations

| Command | Action |
|---|---|
| `query_decisions`, `validate_decision_log` | `decision_log.read` |
| `export_decision_log` | `decision_log.export`, needs approval |
| `archive_decision_log` | `decision_log.archive`; stores a labelled copy and keeps the live records |

## What tampering is detected

Database triggers refuse updates and deletes. The chain is checked whenever the database is opened, and a changed, reordered or missing record makes opening fail.

The chain has no secret key. Someone who can write to the database file can drop the triggers and rebuild the whole chain, or cut records off its end, without being detected. To cover that, export the log regularly and keep the last `decision_log_hash` somewhere they cannot write.
