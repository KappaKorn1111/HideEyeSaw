# ADR 0009 — Secure Artifact-Intake Pipeline

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Prompts 01–05 established the monorepo, domain schemas, console shell, and local evidence vault. HideEyeSaw still needed a secure multi-format intake path that can accept EVTX, JSON, XML, ZIP, CSV, and directory trees without executing imported content, while integrating quarantine, normalized manifests, resource limits, and chain-of-custody with the vault.

## Decision

1. Expand `core/artifact-intake` (`hideeyesaw-artifact-intake`) into the unified secure intake pipeline, preserving the Prompt 02 `intake_artifact` / `ArtifactRecord` API for `hideeyesaw-evidence`.
2. Treat all imported bytes as data only: no shells, interpreters, macros, formula evaluation, external XML entities/DTDs, URL fetches, or archive-member execution.
3. Enforce configurable resource limits with safe production defaults; never disable limits via an undocumented environment variable.
4. Keep quarantine storage separate from trusted vault blobs (`quarantine/{pending,accepted-after-review,rejected,manifests,audit}`).
5. Emit a normalized intake manifest for every attempt (accepted, quarantined, or rejected) using schemas under `schemas/intake-manifest` and `schemas/intake-result`.
6. Enforce an explicit intake lifecycle with audited transitions; invalid transitions fail closed.
7. Extract ZIP members only into isolated temporary storage; never directly into trusted evidence storage.
8. Directory traversal uses nofollow / revalidation patterns to resist symlink escapes and TOCTOU substitution. Workspace `forbid(unsafe_code)` precludes raw `openat`; Unix uses `O_DIRECTORY|O_NOFOLLOW` opens with revalidation, and walks only the requested subdirectory under the authorized root.
9. CSV formula-like values remain unchanged in raw evidence; neutralization applies only in display/export helpers.
10. Vault hand-off requires an injected `KeyProvider` (or explicit non-production synthetic plaintext flag). Fail closed on vault store errors; never accept with only a warning; never mint a fresh undecryptable key per call.
11. Intake results include `schema_version`; lifecycle transitions and quarantine release/reject emit real chain-of-custody events; manifests persist for quarantined/rejected inputs.

## Alternatives Considered

1. Fold intake into `hideeyesaw-vault` only — rejected: format parsers and quarantine workflow exceed vault CAS responsibilities.
2. Trust file extensions for routing — rejected: Fortress requires content inspection.
3. Mutate CSV evidence to neutralize formulas at intake — rejected: alters raw evidence; export-layer neutralization is sufficient.

## Reason for Selection

A dedicated intake crate keeps domain and vault contracts as SSOT while delivering Fortress-grade multi-format ingestion, quarantine, and manifests without inventing additional product names (D-002).

## Consequences

- CI must exercise intake security/limit/malformed matrices via `cargo test -p hideeyesaw-artifact-intake`.
- Console Evidence view surfaces quarantine posture.
- Decision log gains D-014 for secure artifact intake.
- Synthetic fixtures only; no live forensic evidence or malware samples in-repo.
