# HideEyeSaw Intake Manifests

Every intake attempt produces a normalized manifest (`schemas/intake-manifest/v1`).

## Required fields

`manifest_id`, `schema_version`, `intake_request_id`, `artifact_id` (when accepted), `parent_artifact_id` (when applicable), `source_reference`, `source_type`, `authorization_scope`, `declared_filename`, `normalized_relative_path`, `declared_media_type`, `detected_media_type`, `artifact_type`, `size_bytes`, `sha256`, `acquired_at` (when available), `imported_at`, `parser_name`, `parser_version`, `validation_status`, `quarantine_status`, `integrity_status`, `warnings`, `errors`, `child_entries`, `provenance`, `chain_of_custody_reference`, `created_at`.

## Manifest kinds

Single file, EVTX, JSON, XML, CSV, ZIP archive, directory tree, quarantined input, rejected input.

## Intake results

Every operation also returns `IntakeResult` (`schemas/intake-result/v1`) including required `schema_version`, the stable `intake_request_id`, lifecycle state, warnings/errors, and custody/manifest references.

## Guarantees

- Deterministic field and child-entry ordering during canonical serialization  
- Inferred values are marked as inferred; missing provenance is never invented  
- Parser warnings are never concealed  
- Quarantined data is never represented as trusted  
- Credentials/secrets are never included  
- Large ZIP/directory manifests are generated under bounded entry limits  
- Manifests are persisted for accepted, quarantined, and rejected intakes under `quarantine/manifests/`
