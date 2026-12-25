# ADR 0001 — Monorepo Structure

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

HideEyeSaw spans a defensive core, operator console, firmware metadata, virtual hardware harnesses, schemas, and security automation. These components share contracts and must stay version-aligned.

## Decision

Use a single monorepo with strict top-level boundaries:

`core/`, `console/`, `firmware/`, `virtual-hardware/`, `rules/`, `schemas/`, `tests/`, `scripts/`, `docs/`.

Cross-boundary integration happens only through explicit schemas, typed APIs, or documented manifests.

## Alternatives Considered

1. Polyrepo per subsystem
2. Monorepo without enforced boundaries
3. Separate firmware repository only

## Reason for Selection

A monorepo keeps schemas, CI gates, and Fortress checks coherent while still allowing ownership boundaries. Polyrepos would complicate synchronized contract changes for MVP.

## Consequences

- Single CI entrypoint and Makefile
- Contributors must respect package boundaries
- Lockfiles and toolchains are centralized
