# ADR 0006 — Domain Model and Schema System

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Prompt 01/02 established the monorepo, Rust core crates, TypeScript console, and provisional JSON schemas. Those schemas used free-form IDs, lacked shared lifecycle envelopes, and did not define TimelineEvent/Job domain entities or sealed-evidence Fortress enforcement at the persistence layer. HideEyeSaw needs a single domain contract shared by Rust, TypeScript, validation, persistence, APIs, tests, and migrations.

## Decision

1. Adopt JSON Schema Draft 2020-12 schemas under `schemas/<entity>/v1/` with `$id` values `urn:hideeyesaw:schema:<entity>:v1` for Artifact, Evidence, Detection, TimelineEvent, Case, Device, Update, Job, and Policy.
2. Centralize reusable definitions in `schemas/common/v1/definitions.schema.json`.
3. Add `core/domain` (`hideeyesaw-domain`) as the Rust domain SSOT for entities, lifecycle transitions, canonical hashing, evidence sealing, migration harness hooks, and SQLite sealed-evidence immutability triggers.
4. Mirror domain types and boundary validators in `console/src/domain/`.
5. Use RFC 9562 UUIDs (UUIDv7 for new IDs), RFC 3339 UTC timestamps, and SHA-256 integrity digests.
6. Preserve Prompt 02 Fortress evaluation and SWUpdate install contracts as separate schemas (`fortress-context`, `swupdate-manifest`) so operational crates remain valid without conflating them with Policy/Update entities.
7. Require compatibility fixtures and an explicit migration test harness even while only v1 exists.

## Alternatives Considered

1. Evolve Prompt 02 schemas in place with additive optional fields only — rejected: missing required identity/lifecycle fields and entity coverage.
2. Maintain independent hand-written Rust and TypeScript models without schemas as SSOT — rejected: drift risk and weak migration story.
3. Application-only sealed evidence checks without database triggers — rejected: Fortress requires persistence-layer enforcement with no bypass.

## Reason for Selection

Versioned schemas with shared definitions plus a dedicated domain crate give deterministic validation, explicit lifecycle control, and dual-layer immutability while keeping existing Prompt 02 operational crates compiling.

## Consequences

- CI must validate URN schemas, compatibility fixtures, migration harness, and domain crate tests.
- Breaking schema changes require a new major directory and ADR/decision-log updates.
- ADR 0002’s nine operational crates remain; `core/domain` is an additional foundational crate for shared entity contracts.
- Decision log gains D-011 covering domain SSOT and sealed-evidence Fortress rules.
