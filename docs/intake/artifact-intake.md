# HideEyeSaw Artifact Intake

`core/artifact-intake` takes in authorized files, archives, and directories. It identifies, hashes, parses, and stores or quarantines them. Imported content is only ever read as data.

See also [manifests](manifests.md), [quarantine](quarantine.md), and [ADR 0009](../decisions/0009-artifact-intake.md).

## Flow

`received → preflight → hashing → type_detected → validating → parsing → manifest_generated → accepted`

`quarantined`, `rejected`, and `failed` are the other final states. Every transition is written to the audit log and to the attempt's custody file. Invalid transitions are errors.

| Final state | Meaning |
|---|---|
| `accepted` | The original bytes are in the vault, and `artifact_id` is set. |
| `quarantined` | The content was read and refused. It is held in quarantine, byte for byte. |
| `rejected` | The request or source was refused before its content was read safely. Nothing is stored. |
| `failed` | HideEyeSaw's own storage, vault, key, or decision log failed, or the vault refused the actor. This says nothing about the input. |

## Requirements for a request

- `case_id`, `actor_id`, `source_reference`, `declared_filename`, and `collection_method` must be present.
- The actor needs `evidence.ingest` in the declared case, in both the workspace and the vault. The workspace is checked before the source is touched, and a refusal ends as `rejected` with `unauthorized_source`. The vault is checked when content is stored, so its refusal ends as `failed`, also with `unauthorized_source`.
- If a policy asks for approval, the manifest's `format_metadata.approval_id` names it. Repeat the same request with that `approval_id` in `authorization` once it is approved.
- Every filesystem source needs `authorized_root`, and must lie under it. The caller declares it, along with `allow_encrypted_archives`; they limit a request but grant nothing.
- A vault must already exist. Intake never creates a vault or a key, and accepts nothing without one.

## Formats

The content decides the format. A file extension only selects which parser checks text that has no signature.

| Format | Behavior |
|---|---|
| EVTX | Checks header, chunk, and record checksums, sizes, and version (3.x). Normalizes channel, provider, event ID, level, record ID, timestamp, and source offset. |
| JSON | UTF-8 only. Duplicate keys are kept in the original and listed with their path and whether their values conflict. |
| XML | UTF-8 only. Any DTD or entity declaration, XInclude, schema location, or stylesheet reference is refused. |
| ZIP | Lists and hashes members, expanding one at a time into scratch space. Refuses unsafe paths, links, devices, duplicate paths, and encrypted members. |
| CSV | Detects `,` `;` tab or `\|`, or uses `csv_delimiter`. Reports uneven rows and formula-like values, and changes nothing. |
| Directory | Takes in each regular file separately. One bad file does not block the others. |

Formula-like CSV values are neutralized only by `neutralize_for_export`, which leaves plain negative numbers alone.

### Directories

- Every path component is opened relative to its parent without following links. The opened file must be the one that was listed, or it is refused.
- Each accepted file gets its own vault artifact and manifest. The directory's `artifact_id` only groups them and is not a vault artifact (`artifact_id_is_logical`).
- The directory is rejected when files were refused and none was accepted.
- These temporary files are skipped and recorded with the rule that matched: names ending in `~` (`editor_backup_tilde`), names starting with `.#` (`emacs_lock`), `.*.swp` (`vim_swap`), `.DS_Store` (`macos_ds_store`), and `Thumbs.db` (`windows_thumbs_db`).

## Limits

All limits are fields of `IntakeLimits`. `show_limits` prints the defaults, and an intake command can override any of them. An unknown limit name is an error. No environment variable changes a limit.

| Limit | Default |
|---|---|
| `max_file_size_bytes` / `max_total_intake_size_bytes` | 64 MiB / 256 MiB |
| `max_zip_archive_size_bytes` / `max_zip_entry_count` | 64 MiB / 10,000 |
| `max_zip_uncompressed_size_bytes` / `max_zip_entry_uncompressed_bytes` | 256 MiB / 64 MiB |
| `max_zip_compression_ratio` / `max_zip_path_depth` | 100 / 32 |
| `max_directory_recursion_depth` / `max_directory_file_count` | 32 / 10,000 |
| `max_json_nesting_depth` / `max_json_object_key_count` | 32 / 10,000 |
| `max_json_array_length` / `max_json_string_length` | 100,000 / 1 MiB |
| `max_xml_nesting_depth` / `max_xml_element_count` | 32 / 100,000 |
| `max_xml_attribute_count` / `max_xml_text_node_size` | 256 / 1 MiB |
| `max_csv_row_count` / `max_csv_column_count` / `max_csv_field_length` | 1,000,000 / 512 / 1 MiB |
| `max_evtx_record_count` / `max_manifest_entry_count` | 500,000 / 50,000 |
| `max_processing_time_seconds` / `max_memory_bytes` | 300 / 512 MiB |
| `max_concurrent_intake_jobs` / `max_temporary_storage_bytes` | 4 / 512 MiB |

Time is checked between units of work. Memory is an accounted estimate of loaded and retained data. Neither is an operating-system limit.

Parsed JSON takes about 10 to 20 times as much memory as its text. With the default `max_memory_bytes`, JSON logs from about 30 MB (short records) or 50 MB (longer ones) are quarantined as `memory_limit_exceeded`, although they are within `max_file_size_bytes`. Raise `max_memory_bytes` to accept them.

## Command

```bash
cargo run -p hideeyesaw-artifact-intake --bin hideeyesaw-intake -- <command.json|->
```

```json
{
  "command": "intake_artifact",
  "workspace": "/srv/intake",
  "vault_root": "/srv/vault",
  "vault_key_file": "/etc/hideeyesaw/vault-key",
  "request": {
    "source_type": "file",
    "source_reference": "/srv/drop/rows.csv",
    "declared_filename": "rows.csv",
    "collection_method": "manual-copy",
    "authorization": {
      "case_id": "CASE-001",
      "actor_id": "analyst-01",
      "authorized_root": "/srv/drop"
    }
  }
}
```

- `ok: true` means the command ran. Read `result.result.lifecycle_state` to learn whether the input was accepted.
- `include_records: true` adds normalized records of a single file. They contain evidence text.
- The workspace's `authorization.db` must be bootstrapped first, or every intake is refused. See [authorization](../policy/authorization.md).
- The other commands are `list_quarantine`, `release_quarantine`, `reject_quarantine`, and `show_limits`.

The workspace holds `quarantine/`, `manifests/`, `custody/`, `temporary/`, and `authorization.db`. A custody file is a hash-chained list of events, one per line. Its last event names the vault artifact, whose own chain continues in the vault.

## Known limitations

- Intake runs only on Unix-like systems.
- ZIP members are listed and hashed, but are not vault artifacts of their own. Nested archives are not opened.
- Intake EVTX records still omit full EventData normalization in manifests (`complete_field_preservation: false`). Records whose binary XML cannot be decoded are kept and marked `decode_error`. Full authorized normalization and export live in `core/artifact-intake::normalize` (see `docs/normalize/`).
- UTF-16 text is refused as `invalid_encoding`.
- Each file is held in memory while it is parsed, up to `max_file_size_bytes`.
- Custody files are tamper-evident, not signed. Someone who can rewrite a whole file can rebuild its chain.
- The command keeps its audit log in memory for one run. The custody files and the authorization decision log are the lasting record.
- The vault shortens source paths over 512 characters. The intake manifest keeps up to 4,096.
