# HideEyeSaw Authorization

HideEyeSaw enforces authorization server-side through `hideeyesaw-policy`.

## Principles

- Deny by default
- Fail closed on evaluation errors
- Least privilege (separate read / write / export / seal / execute / admin)
- Authentication is not authorization
- Client UI hiding is never authoritative
- Every decision is logged (allow, deny, pending, error)

## Policy SSOT

The domain `Policy` entity (`schemas/policy/v1`) remains the single source of truth.

| Prompt 07 concept | Policy field |
|---|---|
| `policy_id` | `id` |
| `subject_selector` | `subject` |
| `resource_selector` | `resource` |
| obligations / approval / validity / reason | optional additive fields (also readable from `conditions` for legacy rows) |

Only `lifecycle_state=active` policies within `valid_from`/`expires_at` authorize access. Draft, suspended, expired, revoked, and archived policies do not.

## Evaluator flow

1. Validate request
2. Resolve subject / resource / action / environment
3. Enforce AI Fortress boundary
4. Load applicable policies
5. Match selectors and evaluate conditions
6. Conflict resolution (deny overrides allow; approval cannot override deny)
7. Approval binding when required
8. Structured decision
9. Append-only decision log
10. Server-side enforcement

## Enforcement points

Console, API, CLI, background jobs, scheduled jobs, services, AI agents, database-facing services, update workflows, vault, and intake all pass through the evaluator.
