# ADR 0003 — TypeScript Console Boundary

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Operators need a local console to view defensive boundaries, operating-loop status, and Fortress gate summaries without embedding policy enforcement in the UI layer.

## Decision

Build the operator console in `console/` with strict TypeScript, ESLint, Prettier, Vitest, and Vite. The console displays domain state and never grants AI autonomous approval authority.

## Alternatives Considered

1. Server-rendered only admin templates
2. Embedding UI inside Rust (eg. egui) for MVP
3. No UI until later prompts

## Reason for Selection

TypeScript/React provides a fast, strict UI shell while keeping enforcement in Rust/policy/scripts. A foundational console validates monorepo JS tooling early.

## Consequences

- Root `package.json` + `pnpm-lock.yaml` required
- Console changes cannot bypass Fortress; they only present status
- Strict TS settings reject ignored type errors
