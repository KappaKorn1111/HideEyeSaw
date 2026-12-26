# ADR 0004 — Local-First Development

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Malware/forensic labs and firmware work often require offline or air-gapped operation. Privacy requirements forbid mandatory cloud telemetry.

## Decision

Design HideEyeSaw so primary develop/test/analyze/update-validation workflows run locally. Optional remote services must be explicit opt-in and never required for MVP gates.

## Alternatives Considered

1. Cloud-first SaaS control plane
2. Hybrid with mandatory account/telemetry
3. Fully air-gapped with no package registries (impractical for open development)

## Reason for Selection

Local-first satisfies privacy, sandbox, and offline lab constraints while still allowing ordinary dependency fetches during development/CI.

## Consequences

- Scripts and tests must work on a clean local checkout
- Virtual harness cannot silently pretend QEMU ran if missing
- Evidence defaults to local storage semantics
