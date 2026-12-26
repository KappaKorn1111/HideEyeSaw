# ADR 0010 — HideEyeSaw Policy Authorization Engine

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

Prompts 01–06 delivered the monorepo, domain Policy entity, Fortress gates, console shell, evidence vault, and artifact intake. HideEyeSaw still needed a deny-by-default ABAC authorization engine with human approval, AI restrictions, immutable decision logs, and server-side enforcement at vault/intake boundaries.

## Decision

1. Expand `core/policy` (`hideeyesaw-policy`) into the authorization engine while preserving the Fortress public API (`evaluate_fortress` and related types).
2. Keep the domain `Policy` schema/entity as SSOT; map Prompt 07 selectors onto `subject`/`resource` and add optional additive fields (`obligations`, `approval_requirement`, `valid_from`, `reason`, lifecycle `suspended`, additional policy kinds).
3. Implement a centralized evaluator with conflict resolution (deny overrides allow; fail closed; approval cannot override deny).
4. Persist append-only hash-chained decision logs; support in-memory and SQLite backends.
5. Enforce authorization in vault ingest and artifact intake in addition to Fortress gates.
6. Add supporting schemas for authorization request/decision, approval, and decision-log records without redefining Policy.

## Alternatives Considered

1. Client-only authorization / route hiding — rejected: not authoritative.
2. Framework-default RBAC without resource attributes — rejected: insufficient for case/evidence/device scope.
3. Redefining Policy with new field names — rejected: breaks Prompt 03 SSOT and D-011.

## Reason for Selection

Reusing the Policy entity preserves schema continuity while delivering Fortress-grade ABAC, approvals, AI boundaries, and auditable decisions under the HideEyeSaw name only (D-002).

## Consequences

- CI layout/docs must include `docs/policy/` and supporting schemas.
- Vault and intake fail closed when authorization denies.
- Decision log gains D-015.
