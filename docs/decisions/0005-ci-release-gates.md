# ADR 0005 — CI Release Gates

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Fortress requires non-negotiable quality and security gates before merge/release. Manual checklists are insufficient.

## Decision

Implement GitHub Actions CI with nine jobs — Repository, Rust, TypeScript, Schemas, Firmware, Virtual hardware, Security, Integration, Documentation — using pinned action versions, uploading manifests/logs/artifacts, and mirroring gates through `make ci`.

## Alternatives Considered

1. Minimal lint-only CI
2. Unpinned floating action tags
3. Release without integration job

## Reason for Selection

Pinned, comprehensive gates encode Fortress release-blocking requirements and keep local/CI parity via the Makefile.

## Consequences

- PRs that fail any Fortress release gate cannot ship
- Contributors should run `make ci` before review
- Artifact uploads preserve build metadata and failure evidence
