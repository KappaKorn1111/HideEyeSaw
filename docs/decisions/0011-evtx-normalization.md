# ADR 0011 — EVTX Normalization and Export

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

ADR 0009 placed hostile EVTX framing and a bounded binary-XML `System` decoder in `core/artifact-intake`, intentionally leaving EventData unnormalized (`complete_field_preservation: false`). Prompt 08 requires a full, authorized Windows Event Log normalization pipeline: preserved identifiers and source offsets, structured failures, resource limits, deterministic ordering, and JSON/CSV export — without inventing a new HideEyeSaw subsystem name (D-002).

## Decision

1. Implement Prompt 08 as the `normalize` module inside `core/artifact-intake`, reusing the same bounded EVTX framing and expanding the binary-XML decoder for System identifiers plus EventData/UserData.
2. Original EVTX bytes are never modified. Event strings are never executed, never passed to a shell, and never treated as authoritative over raw record bytes.
3. Parse status may be `complete` only when every record is accounted for with zero failures and zero skips. Corrupted or undecodable records produce structured `ParserError` entries, audit events, and a non-complete status (`partial`, `failed`, `resource_limited`, `quarantined`, or `cancelled`).
4. Source offsets from EVTX framing are recorded as `exact` when validated against the artifact size. When byte offsets are unavailable, use an explicit non-byte fallback reference (artifact id, channel, record id, parser sequence, raw-record hash) labeled `offset_status: unavailable` — never fabricate offset `0`.
5. `normalized_event_id` is a deterministic SHA-256 over parser identity, configuration fingerprint, artifact id, channel, record id, offset, sequence, and raw-record hash. Export never regenerates ids.
6. JSON array, JSON Lines, parse-summary, error, and CSV exports require server-side authorization (`EvidenceInspect` to parse, `EvidenceExport` to export). CSV formula neutralization happens only in the export layer and does not rewrite legitimate negative numbers.
7. Parser resource limits are explicit (`ParserLimits`) with safe production defaults and are recorded in parse metadata. Exhaustion yields `resource_limited` without silent continuation.

## Alternatives Considered

1. New crate for EVTX normalization — rejected: would invent a subsystem name and split hostile-format parsing away from the crate that already owns it (ADR 0009).
2. Placing normalization in `timeline` — rejected: timeline correlates chronological events; it does not own binary EVTX decoding.
3. Trusting an external `evtx` crate for full normalization — rejected: toolchain/edition and panic/recursion risks documented in ADR 0009 still apply.
4. Claiming intake manifests have complete field preservation once Prompt 08 exists — rejected: intake remains a bounded structural path; full normalization is a separate authorized API.

## Consequences

- Operators can normalize authorized EVTX artifacts into deterministic records and exports without altering evidence bytes.
- Decoder coverage remains bounded: rendered messages are rare in raw EVTX and stay null when absent; unsupported value types are preserved as hex with `encoding: unsupported` rather than invented text.
- Regression fixtures are synthetic only; no sensitive real-world logs are committed.
- Decision log gains D-016; docs live under `docs/normalize/`.
