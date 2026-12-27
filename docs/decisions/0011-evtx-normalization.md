# ADR 0011 — EVTX Normalization and Export

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

ADR 0009 placed hostile EVTX framing and a bounded binary-XML `System` decoder in `core/artifact-intake`, intentionally leaving EventData unnormalized (`complete_field_preservation: false`). Prompt 08 requires a full, authorized Windows Event Log normalization pipeline: preserved identifiers and source offsets, structured failures, resource limits, deterministic ordering, and JSON/CSV export — without inventing a new HideEyeSaw subsystem name (D-002).

## Decision

1. Implement Prompt 08 as the `normalize` module inside `core/artifact-intake`. It has its own framing pass and shares the bounded binary-XML decoder with intake. Intake still reads only the `System` identifiers it needs.
2. `Normalizer` is the only way to parse or export. It authorizes the caller (`EvidenceInspect` to parse, `EvidenceExport` to export), limits concurrent jobs across processes, and writes a hash-linked chain-of-custody file for every parse. If the attempt cannot be recorded, no result is returned.
3. `parse_vaulted` takes the case, hash and size from the vault's record. `parse_bytes` is for bytes the caller already holds, and trusts the caller's case.
4. Original EVTX bytes are only borrowed. Event strings are data: never executed, resolved, or preferred over the raw record.
5. A parse is `complete` only when there are no errors, failures or skips. Every byte range that was not parsed is an error with its offset and length. A damaged chunk does not stop later chunks from being parsed.
6. Every value in a record goes to a normalized field, `event_data` or `other_fields`, is noted in a warning, or fails the record. Bytes with no exact text form are kept as hexadecimal.
7. `time_created` is the event's own `SystemTime`. Without one, it is the record's written time, marked `inferred`.
8. EVTX framing always gives exact offsets. The labeled non-byte reference exists for sources without them. An offset is never invented.
9. `normalized_event_id` is a SHA-256 over parser identity, configuration, artifact, channel, record ID, offset, sequence and raw-record hash. Export never regenerates it.
10. An export approval covers one parse, format, destination and set of options. Exports are streamed under a size limit, and an export file gets its name only when complete and recorded.
11. Expected output for each regression fixture is committed. A change to it fails the tests unless `changes.json` records a reason.

## Alternatives Considered

1. New crate for EVTX normalization — rejected: would invent a subsystem name and split hostile-format parsing away from the crate that already owns it (ADR 0009).
2. Placing normalization in `timeline` — rejected: timeline correlates chronological events; it does not own binary EVTX decoding.
3. Trusting an external `evtx` crate for full normalization — rejected: toolchain/edition and panic/recursion risks documented in ADR 0009 still apply.
4. Claiming intake manifests have complete field preservation once Prompt 08 exists — rejected: intake remains a bounded structural path; full normalization is a separate authorized API.

## Consequences

- Operators can normalize authorized EVTX artifacts into deterministic records without altering evidence.
- A record's own failure costs only that record, but a broken record length costs the rest of its 64 KiB chunk, because the next record cannot be found. The range is reported.
- A chunk that fails its checksum is reported and not parsed, unless the file is flagged dirty. Records in slack space are reported as a byte count and not recovered.
- All fixtures are synthetic. The decoder has not been compared with a reference parser on real Windows logs.
- Exports of a parse need its custody file, so results from another workspace cannot be exported.
