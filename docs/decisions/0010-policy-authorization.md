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
5. Authorize every vault operation, artifact intake, quarantine review and job gate, in addition to Fortress gates.
6. Add supporting schemas for authorization request/decision, approval, and decision-log records without redefining Policy.
7. Keep subjects, policies, approvals and the decision log in one SQLite file per vault and per intake workspace. Callers state only who they are and which approval they hold; everything else about them is looked up.
8. Require approval for a fixed set of high-impact actions, whatever the policy says.
9. Start each database with a one-time bootstrap by two people, which installs baseline policies.

## Alternatives Considered

1. Client-only authorization / route hiding — rejected: not authoritative.
2. Framework-default RBAC without resource attributes — rejected: insufficient for case/evidence/device scope.
3. Trusting roles, cases or actor type sent with the request — rejected: any caller could claim them.
4. One authorization database for all vaults and workspaces — rejected for now: a vault would no longer be self-contained. The cost is enrolling people in each one.
5. Redefining Policy with new field names — rejected: breaks Prompt 03 SSOT and D-011.

## Reason for Selection

Reusing the Policy entity preserves schema continuity while delivering Fortress-grade ABAC, approvals, AI boundaries, and auditable decisions under the HideEyeSaw name only (D-002).

## Consequences

- CI layout/docs must include `docs/policy/` and supporting schemas.
- Vault and intake fail closed when authorization denies.
- Architecture decision log gains D-015.
- Existing vaults and workspaces deny everyone until bootstrapped.
- The vault, intake and orchestration APIs and command formats change: they take a caller, and intake quarantine commands take a workspace.
- Callers are not authenticated, and the decision log's hash chain has no key. `docs/policy/` states what each means for operators.
