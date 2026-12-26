# ADR 0009 — Secure Artifact-Intake Pipeline

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Prompts 01–05 established the monorepo, domain schemas, console shell, and evidence vault. HideEyeSaw still needed a way to take in EVTX, JSON, XML, ZIP, CSV, and directories from untrusted sources without executing them.

## Decision

1. `core/artifact-intake` is the single intake pipeline, with one entry point. The Prompt 02 `intake_artifact` / `ArtifactRecord` API stays for `hideeyesaw-evidence`.
2. Content is data. The crate starts no processes and opens no network connections, and a test scans its source for both.
3. A vault is required. Intake opens an existing vault with its own key and never creates either, so nothing can be accepted into storage that cannot be read back.
4. Refused content is quarantined only if it was read safely. Otherwise it is rejected with no copy kept. HideEyeSaw's own failures are `failed`, and are never blamed on the input.
5. Files are opened relative to their parent directory's descriptor with `O_NOFOLLOW`, and compared with what was listed. A canonical-path check alone can be raced.
6. ZIP members are expanded one at a time into scratch space, to measure and hash them. They are not stored as separate artifacts.
7. Each attempt and each quarantined object has a hash-chained custody file, using the vault's chain format.
8. Releasing content from quarantine does not make it evidence. It must pass intake again.
9. Limits have safe defaults and are set only through configuration.

### EVTX decoder

HideEyeSaw uses its own bounded decoder for record headers and the binary XML `System` element, instead of the `evtx` crate:

- Version 0.18 needs a newer Rust edition than the pinned 1.83.0 toolchain supports.
- Version 0.8.5 can panic on hostile input and recurses without a limit. It also turns on `serde_json/preserve_order` for the whole workspace, which affects canonical serialization.

The cost is narrower coverage: event data is not normalized, and manifests say so. During development, the decoder was compared with the independent Python `evtx` package on three public sample logs (4,146 records). Channel, provider, event ID, level, record ID, and timestamp agreed. Those samples are not in the repository.

## Alternatives Considered

1. Intake inside `hideeyesaw-vault` — rejected: parsing hostile formats does not belong with evidence storage and keys.
2. Trusting file extensions — rejected: they are controlled by the source.
3. Neutralizing CSV formulas at intake — rejected: it would alter evidence. Export does it.
4. Creating a vault or key when none is given — rejected: a throwaway key would leave evidence unreadable.
5. Rejecting a whole directory for one bad file — rejected: it would let one file block a collection.

## Consequences

- Intake runs only on Unix-like systems.
- The vault command gains `--key-file`. Without it, an encrypted vault cannot be read after the command ends.
- `make test` runs the malformed-input, limit, and containment tests, and checks real command output against the schemas.
- The remaining limitations are listed in `docs/intake/artifact-intake.md`.
