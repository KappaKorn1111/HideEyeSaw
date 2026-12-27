# EVTX Normalized Export

Exports operate on normalized records only. Original EVTX evidence is never rewritten.

## Formats

| Format | API | Contents |
|---|---|---|
| JSON array | `export_json_array` | Metadata + `events` array |
| JSON Lines | `export_json_lines` | Metadata line, then one event per line |
| Parse summary | `export_parse_summary` | Status, counts, limits, warnings |
| Errors | `ExportFormat::Errors` | Structured parser errors |
| CSV | `export_csv` | Tabular columns in stable order |

## Authorization

Exports require `EvidenceExport` through the policy engine (custodian role under baseline policies, with human approval). Unauthorized exports are denied and audited.

## Determinism

- UTF-8
- Canonical JSON key ordering (`sort_value`)
- Deterministic record ordering (`ORDERING_VERSION` = `1.0.0`)
- Explicit nulls for unavailable fields in JSON
- Stable CSV column order (`CSV_COLUMNS`)
- Export never regenerates `normalized_event_id`

## CSV formula handling

Formula-like values (`=`, `+`, `@`, and non-numeric leading `-`) may be neutralized in the export layer only (`'` prefix) when `neutralize_csv_formulas` is set. Plain negative numbers are left unchanged. Neutralization never mutates stored evidence.

## Required event fields in JSON exports

`normalized_event_id`, `source_artifact_id`, `source_sha256`, `channel`, `provider_name`, `event_id`, `record_id`, `source_offset`, `source_length`, `offset_status`, `time_created`, `timestamp_quality`, `event_data`, `rendered_message`, `raw_record_hash`, `parser_version`, `normalization_version`, `normalization_warnings`, plus schema/export metadata and parse counts.
