# HideEyeSaw Artifact Intake

The intake pipeline identifies, validates, hashes, classifies, quarantines, and normalizes authorized inputs **without executing imported content**.

## Supported formats

| Format | Detection | Parser |
|---|---|---|
| EVTX | `ElfFile\0` magic | `hideeyesaw-evtx` |
| JSON | UTF-8 object/array | `hideeyesaw-json` |
| XML | XML declaration / element (XXE/DTD disabled) | `hideeyesaw-xml` |
| ZIP | `PK` magic | `hideeyesaw-zip` |
| CSV | Text + delimiter heuristics | `hideeyesaw-csv` |
| Directory | Explicit authorized root + requested source path | `hideeyesaw-directory` |

File extensions are never trusted alone.

## Intake flow

1. Receive input reference  
2. Confirm authorization scope  
3. Apply path and resource limits (including concurrent job, memory, and temporary-storage ceilings)  
4. Inspect metadata  
5. Detect actual type  
6. Calculate SHA-256  
7. Validate size/content  
8. Quarantine suspicious/unsupported inputs  
9. Parse supported content safely (timeouts checked continuously during parse loops)  
10. Generate normalized manifest (persisted for accepted, quarantined, and rejected attempts)  
11. Store accepted metadata/content via vault only when a `KeyProvider` hand-off is configured  
12. Create chain-of-custody / audit events for transitions, directory children, and quarantine actions  
13. Return structured `IntakeResult` (includes `schema_version`)

## Lifecycle

`received → preflight → hashing → type_detected → validating → parsing → manifest_generated → accepted`  
Validating/parsing may also transition to `quarantined` or `rejected`. Any active state may transition to `failed`. Terminal transitions use the lifecycle state machine (no raw field overwrite). Failed/rejected/quarantined results preserve the original `intake_request_id`.

## EVTX layout

The EVTX parser follows the Microsoft / libevtx file-header, chunk, and record offsets:

- File header: first/last chunk at `0x08`/`0x10`, `header_size` at `0x20`, versions at `0x24`/`0x26`, first-chunk offset (`header_block_size`) at `0x28`
- Chunk: last event record data offset at `0x2C`; records begin at chunk+512
- Record magic: `0x00002a2a` (`**\0\0`)

Channel, provider, event ID, level, record ID, and timestamp are extracted when present. Unsupported or unverified BinXml fields (including template instances) are marked explicitly. Event strings are never executed.

## Directory traversal

Directory intake walks **only the requested source directory**, which must lie under `authorization.authorized_root`. Symlinks are rejected by default (escape attempts are detected without following). Special files (FIFO, device, socket) are rejected.

Because the workspace forbids `unsafe_code`, Unix traversal uses `O_DIRECTORY | O_NOFOLLOW` opens plus `symlink_metadata` revalidation rather than raw `openat(2)`. Non-Unix builds use the same path + nofollow-preflight fallback. Quarantine recovery never follows symlinks when re-reading source bytes.

## Vault hand-off

Accepted content is stored in the evidence vault only when `IntakeConfig.vault` supplies a `VaultHandOff` with an injected `KeyProvider`. Production paths never auto-create a plaintext vault and never generate a fresh random key per call. Synthetic plaintext initialization requires an explicit non-production `allow_plaintext_synthetic_fixtures` flag. Vault store failures fail closed (quarantine/reject) — intake is never marked `accepted` with only a warning.

## Resource limits

All limits in `IntakeLimits` are enforced, including:

- `max_memory_bytes` (parser working-set accounting)  
- `max_concurrent_intake_jobs` (process-wide permit)  
- `max_temporary_storage_bytes` (ZIP extract accounting)  
- `max_processing_time_seconds` (checked at stage boundaries and inside parse/stream loops)

Limit failures produce structured quarantine/reject reasons and persist intake manifests under `quarantine/manifests/{intake_request_id}.intake.json`.

## CLI

```bash
cargo run -p hideeyesaw-artifact-intake --bin hideeyesaw-intake -- <command.json|->
```

Commands include `intake_artifact`, `list_quarantine`, `release_quarantine`, `reject_quarantine`, and `show_limits`. CLI vault hand-off requires `allow_plaintext_synthetic_fixtures` for synthetic fixtures, or the library API with an injected `KeyProvider` against a pre-initialized encrypted vault.

## Fortress guarantees

- Never execute imported files, archive members, scripts, macros, or formulas  
- Never resolve external XML entities or DTDs  
- Never follow unsafe symlinks or write outside configured roots  
- Never extract ZIP members into the trusted vault without validation  
- Never mutate raw evidence to “make it look safe”  
- Never silently continue after vault or integrity failure
