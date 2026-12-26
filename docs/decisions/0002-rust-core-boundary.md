# ADR 0002 — Rust Core Boundary

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Evidence integrity, policy evaluation, scoring, and update validation are safety-critical and must be deterministic and testable without a UI.

## Decision

Implement the shared defensive domain in a Rust workspace under `core/` with nine crates, workspace lints forbidding `unsafe_code`, pinned toolchain `1.83.0`, and a committed `Cargo.lock`.

## Alternatives Considered

1. TypeScript-only core
2. Mixed Python core services
3. Single Rust crate without package boundaries

## Reason for Selection

Rust provides strong typing and memory safety for integrity-sensitive paths. Multiple crates keep responsibilities explicit and independently testable.

## Consequences

- Console consumes contracts/schemas rather than re-implementing core policy
- CI must run full cargo fmt/clippy/check/test/release gates
- FFI/IPC may be added later, but core logic remains Rust-first
