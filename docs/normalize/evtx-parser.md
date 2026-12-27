# EVTX Parser and Normalization

HideEyeSaw normalizes authorized Windows Event Log (EVTX) artifacts through `core/artifact-intake::normalize`.

## Capabilities

- Read authorized EVTX byte streams (never execute content).
- Preserve the original EVTX artifact unchanged.
- Parse event records into normalized records with original identifiers.
- Preserve exact source offsets from EVTX framing when available; otherwise emit an explicit non-byte fallback reference.
- Preserve parser errors and partial results; never silently discard events.
- Enforce configurable resource limits; fail as `resource_limited` when exhausted.
- Require server-side authorization before parsing (`EvidenceInspect`).

## Parse statuses

| Status | Meaning |
|---|---|
| `complete` | Every record accounted for; zero failures and zero skips |
| `partial` | Some successes and some failures/skips |
| `failed` | No usable successes, or integrity/file failure before output |
| `quarantined` | Input must not be treated as complete evidence |
| `resource_limited` | A configured limit stopped parsing |
| `cancelled` | Cooperative cancellation |

`complete` is forbidden when any event was skipped or unaccounted for.

## Normalized fields

Each `NormalizedEvent` includes: deterministic `normalized_event_id`, `source_artifact_id`, channel/provider/event identifiers, level/task/opcode/keywords, record id, source offset/length/`offset_status`, UTC `time_created` plus `timestamp_quality`, computer/user/process/thread/activity ids when present, `event_data`, optional `rendered_message`, raw-record reference and hash, parser/normalization versions, `source_order` / `parser_sequence`, embedded `source_reference`, and `normalization_warnings`.

Unavailable source values are `null` (or an explicit unavailable state). Missing values are never invented.

## Source offsets

- Exact framing offsets are validated against artifact size.
- Record IDs are never used as offsets.
- Unavailable offsets keep record id + raw-record hash and a reason string.
- Non-byte fallback format: `non_byte:artifact=…;channel=…;record_id=…;seq=…;raw_hash=…;reason=…`

## Resource limits

`ParserLimits` (production defaults): max EVTX file size, record count, event-data size, rendered-message size, parser memory, processing time, output record count, export size, concurrent jobs. Active limits are copied into every parse result.

## Security

- Process only authorized artifacts.
- Never execute imported files, event strings, shells, interpreters, or URLs.
- Never load external resources while parsing.
- Never alter original EVTX bytes.
- Never trust rendered messages as authoritative evidence.
- Never bypass resource limits or client-side-only authorization.
