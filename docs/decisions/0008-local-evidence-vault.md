# ADR 0008 — Local HideEyeSaw Evidence Vault

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Prompts 01–04 established the monorepo, domain schemas, sealed-evidence immutability, Fortress policy gates, and the operator console shell. HideEyeSaw still lacked a local-first evidence vault that stores authorized artifact bytes with integrity, provenance, chain of custody, duplicate relationships, encryption at rest, and safe recovery after interruption.

## Decision

1. Add `core/vault` (`hideeyesaw-vault`) as the local evidence vault crate, depending on `hideeyesaw-domain` and `hideeyesaw-policy`.
2. Use two storage layers: SQLite metadata (`metadata/vault.db`) and content-addressed blob storage (`blobs/<aa>/<bb>/<sha256>`).
3. Keep Artifact and Evidence JSON Schemas as the entity SSOT; add supporting schemas for chain-of-custody events and vault encryption configuration only.
4. Default production encryption mode is **required**, using ChaCha20-Poly1305 AEAD via a vetted library. Keys are obtained from a `KeyProvider` and never stored beside the vault, in logs, or in fixtures.
5. Enforce vault lifecycle transitions separately from domain Artifact lifecycle, mapping finalized vault states onto domain Artifact lifecycle values.
6. Detect exact duplicates by SHA-256 + measured size with a uniqueness claim on `content_objects`; preserve per-import provenance and chain events.
7. Expose typed commands (library + `hideeyesaw-vault` CLI) with structured JSON results and audited failures.

## Alternatives Considered

1. Extend `EvidenceStore` in `hideeyesaw-domain` only — rejected: blob CAS, encryption, and recovery exceed domain persistence scope.
2. Custom cryptography — rejected: Fortress requires vetted AEAD libraries.
3. Filename/path-based storage identity — rejected: non-deterministic and unsafe for duplicates and traversal.

## Reason for Selection

A dedicated vault crate preserves domain SSOT while delivering Fortress-grade local evidence preservation, encryption, chain of custody, and recovery without inventing parallel entity contracts.

## Consequences

- CI must include `core/vault` in repository layout checks and Rust workspace gates.
- Documentation must cover vault operations, encryption configuration, and chain of custody.
- Decision log gains D-013 for the local evidence vault.
- Synthetic plaintext fixtures are allowed only when explicitly configured and never in production.
