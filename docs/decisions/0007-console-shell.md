# ADR 0007 — Terminal-Inspired HideEyeSaw Console Shell

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Operators need a local, accessible console shell that communicates security status clearly, supports keyboard-only use, and never treats color as the only status signal (Fortress). Prompt 03 delivered domain schemas and TypeScript validators; Prompt 04 must present functional navigation without inventing additional product names (D-002).

## Decision

Implement the HideEyeSaw operator console as a React + Vite SPA in `console/` with:

1. A terminal-inspired dark design-token system (`console/src/styles/`)
2. Centralized status mapping (`console/src/status/statusMap.ts`) pairing label + description + icon + visual token
3. Functional routes: Analysis, Engineering, Cases, Evidence, Lab, Updates
4. Shared loading / empty / error / offline / unauthorized / not-found / success / partial / requires-review states
5. Responsive navigation: desktop sidebar; tablet/mobile focus-trapped drawer with Escape-to-close and focus restore
6. Safe error redaction and domain validation at the API boundary

## Alternatives Considered

1. Keep the single static landing page from Prompt 02
2. Adopt a heavyweight component library with opaque a11y behavior
3. Color-coded badges without text labels

## Reason for Selection

A thin, owned component set keeps Fortress accessibility rules enforceable in code review and tests. Functional route labels avoid D-002 naming drift. Tokenized status mapping prevents color-only regressions.

## Consequences

- `react-router-dom` is required for deep links and history
- Accessibility and responsive tests are release-blocking via `pnpm test` / `make ci`
- Console documentation and keyboard-test notes live under `docs/console/`
- Domain entity types remain SSOT in `console/src/domain/`; UI must not fork conflicting models
