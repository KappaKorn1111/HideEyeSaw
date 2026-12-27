# EVTX Normalized Export

Exports are written from normalized records. Original EVTX evidence is never touched.

`Normalizer::export` writes a new file with mode `0600` to the workspace's `exports` directory. `Normalizer::export_to` writes to a writer. Both return a receipt with the SHA-256, size and counts, and add the export to the parse's custody chain.

## Formats

| `ExportFormat` | Contents |
|---|---|
| `JsonArray` | `{"events": [...], "export": {...}}` |
| `JsonLines` | A line with `{"export": {...}}`, then one event per line |
| `ParseSummary` | `{"export": {...}, "summary": {...}}`; the summary follows `schemas/evtx-parse-result/v1` |
| `Errors` | `{"errors": [...], "export": {...}}` |
| `Csv` | A header row with `CSV_COLUMNS`, then one row per event |

`export` holds the schema, ordering and parser versions, the source hash, the parse status and the counts. CSV has no place for them, so read them from the receipt, the custody chain or a summary export.

`quarantined_record_count` is always 0: whole artifacts are quarantined, never single records.

## Authorization

Exports need `EvidenceExport`: the custodian role plus approval by another person under the baseline policies. The case comes from the parse and must match its custody record. An approval covers one parse, format, destination and set of CSV options.

A refusal is added to the custody chain when the caller may at least inspect the evidence. Every refusal is in the policy decision log.

## Determinism

Exporting the same parse twice gives the same bytes: sorted JSON keys, explicit nulls, versioned event order. Parsing the same file again changes only the parse and error IDs and the clock times. `normalized_event_id` is never regenerated.

## CSV

- Values are quoted as RFC 4180 requires. A null and an empty string are both empty; use JSON to tell them apart.
- `event_data` and `other_fields` are not in the CSV.
- With `neutralize_csv_formulas`, values that a spreadsheet could run get a `'` prefix. Negative numbers are left alone. Stored records never change.
- Values are cut only when `max_csv_field_chars` is set, and the receipt and custody chain record how many were.

## Failures

A failed export returns a structured error and is recorded as `evtx.export_failed`. `export` leaves no file. With `export_to`, discard whatever the writer received.

| Code | Cause |
|---|---|
| `max_export_size_bytes` | The export would pass the limit |
| `export_write_failed` | The file or writer refused the data |
| `malformed_output` | An event disagrees with its source reference or its parse. Summary and error exports still work |
