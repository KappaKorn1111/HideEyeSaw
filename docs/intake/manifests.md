# HideEyeSaw Intake Manifests

Every intake attempt writes one manifest to `manifests/<manifest_id>.json`. Each accepted file in a directory also gets its own, linked by `parent_artifact_id`.

Schemas: `schemas/intake-manifest/v1`, `schemas/intake-result/v1`, and `schemas/intake-quarantine-report/v1`. `make intake-contract` runs the command and validates everything it writes against them.

## Kinds

`evtx_file`, `json_file`, `xml_file`, `csv_file`, `zip_archive`, `directory_tree`, `quarantined_input`, `rejected_input`, and `single_file`. Accepted input always has a specific format, so `single_file` is reserved. `rejected_input` is also used when an attempt `failed`.

## Guarantees

- `artifact_id` is present only for accepted input. The schemas enforce this.
- Keys and child entries are sorted, so the same content gives the same order.
- Missing values are left out, never filled in. `acquired_at_origin` is `supplied` or `unknown`.
- Values that HideEyeSaw worked out, such as a detected delimiter, are listed in `inferred_fields`.
- A manifest is never cut short. Going over `max_manifest_entry_count` refuses the input.
- Rejected requests may have empty `source_reference`, `declared_filename`, or `authorization_scope`, because that is what was supplied.
- Text that quotes input is limited to 512 characters. Manifests name files and CSV columns, so treat them as case material.

## Child entries

ZIP members carry their original and normalized path, declared, measured and compressed size, method, and SHA-256. An encrypted member that was authorized has no SHA-256 and stays `pending`.

Directory children carry either `artifact_id` and `manifest_reference`, or `quarantine_reason` with `triggered_limit` and, when content was kept, `quarantine_id`.

## Format metadata

`format_metadata` holds counts and parser decisions. EVTX manifests always state `complete_field_preservation: false`, because not every field is normalized.
