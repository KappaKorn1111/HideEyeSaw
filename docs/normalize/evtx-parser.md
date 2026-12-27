# EVTX Parser and Normalization

HideEyeSaw normalizes authorized Windows Event Log (EVTX) artifacts through `core/artifact-intake::normalize`. See [ADR 0011](../decisions/0011-evtx-normalization.md) for the reasons behind the design and [export.md](export.md) for exports.

```rust
let session = Normalizer::new(workspace, &authorization)?;
let result = session.parse_vaulted(&mut vault, artifact_id, &caller, &ParseConfig::default())?;
```

Use `parse_vaulted` for stored evidence. `parse_bytes` accepts bytes the caller already holds and trusts the case the caller names.

## Parse statuses

| Status | Meaning |
|---|---|
| `complete` | Every record normalized; no errors, failures or skips |
| `partial` | Some records normalized, and something was not |
| `failed` | Nothing normalized, or the source hash did not match |
| `quarantined` | The vault holds the artifact in quarantine; it was not read. Only callers who may inspect quarantined evidence get this result; others are refused |
| `resource_limited` | A limit ended the parse, dropped records, or no job slot was free |
| `cancelled` | The caller's cancellation flag was set |

A `complete` result can still have warnings.

## Failures

Each error has a code, a message without event text, the record ID when known, and the offset and length of what was not parsed.

| Code | Effect |
|---|---|
| `truncated_header`, `missing_magic`, `unsupported_version`, `invalid_header_size`, `header_checksum` | The file is not parsed |
| `chunk_checksum`, `invalid_free_space`, `unrecognized_chunk` | That chunk is not parsed; later ones are |
| `corrupted_record`, `invalid_record_length` | The rest of that chunk is not parsed; one failed record is counted, because the number lost is unknown |
| `binxml_decode`, `invalid_source_reference` | That record fails |
| `max_event_data_size`, `max_rendered_message_size`, `event_data_field_count` | That record fails |
| `missing_chunks`, `trailing_bytes` | The rest of the file is parsed |
| `stopped_on_record_failure`, `cancelled`, `parser_defect`, other `max_*` | Parsing stops; the remaining range is reported |
| `integrity_mismatch`, `artifact_quarantined` | Nothing is parsed |

## Fields

Every field is present in each `NormalizedEvent`, and is `null` when the source has no value. Names and types are in `schemas/normalized-event/v1`.

- `event_data` holds `EventData` and `UserData` values in source order. A `Data` element uses its `Name`; other elements use their path, such as `LogFileCleared/SubjectUserName`.
- `other_fields` holds every value with no field of its own, such as `Event/System/EventID/@Qualifiers`.
- `encoding` says how a value was derived. `hex` and `unsupported` values are the source bytes: binary, ANSI text (EVTX does not record its code page), invalid UTF-16, arrays other than string arrays, and `SYSTEMTIME`.
- `time_created` is the event's `SystemTime`, with its ticks in `time_created_filetime`. When it is missing, the record's written time is used and `timestamp_quality` is `inferred`. `record_written_filetime` is always the written time.
- `record_id` falls back to the record header, with a warning.
- `rendered_message` is not authoritative and is rarely present in EVTX files. Messages are not looked up from provider files.

## Source references

EVTX framing gives every normalized record an `exact` offset, checked against the artifact size. `SourceReference::non_byte_fallback` is for sources without byte offsets. It needs a reason, carries no number, and its text form starts with `non_byte:`.

## Ordering

Events sort by artifact, channel, exact offset, record ID, timestamp, event ID, raw-record hash and normalized ID. Missing values sort last at each step, and numeric identifiers compare as numbers. The rule is versioned as `ORDERING_VERSION`. `source_order` and `parser_sequence` keep the order in the file.

## Limits

| Limit | Production default |
|---|---|
| `max_evtx_file_size_bytes` | 64 MiB |
| `max_record_count` | 500,000 |
| `max_event_data_size`, per record: all names and values in `event_data` and `other_fields` | 64 KiB |
| `max_rendered_message_size`, per record | 16 KiB |
| `max_parser_memory_bytes`, estimated, including the input | 512 MiB |
| `max_processing_time_seconds`, checked between records | 300 |
| `max_output_record_count` | 500,000 |
| `max_export_size_bytes` | 256 MiB |
| `max_concurrent_parsing_jobs`, per workspace, across processes | 4 |

Fixed decoder bounds also apply: 256 values in each of `event_data` and `other_fields`, 4,096 bytes per `System` identifier, and 50,000 tokens per record. Exceeding one fails the record. Element and attribute names are cut to 64 characters with a warning.

Results record the active limits, the last normalized sequence and the first one that was not.

## Custody

Each parse writes `custody/<parse_request_id>.chain.jsonl` in the workspace. It holds the start, every failed record, any limit or integrity failure, the outcome, and later exports of that parse. It contains no event text. Refused parses are in the policy decision log only.

## Regression fixtures

`tests/fixtures/evtx-normalize` holds the expected output for 28 synthetic logs, built by `core/artifact-intake/tests/evtx_regression.rs`. Schema tests validate the same files. To change expectations on purpose:

```bash
EVTX_FIXTURE_REASON="why" cargo test -p hideeyesaw-artifact-intake --test evtx_regression
```

This adds an entry to `changes.json` with `"review": "pending"`. The reviewer replaces that with their name.
