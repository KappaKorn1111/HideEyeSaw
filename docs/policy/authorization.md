# HideEyeSaw Authorization

`hideeyesaw-policy` decides every request on the server side. The vault, the artifact intake and the job state machine call it before they act.

## Principles

- Deny by default, and deny on any evaluation error or when the decision cannot be logged
- Least privilege: reading, writing, sealing, exporting and administering are separate actions
- Authentication is not authorization
- Hiding something in the console is never a control
- Every decision is logged: allow, deny, pending and error

## Setting up

Subjects, policies, approvals and the decision log live in one SQLite file:

- Vault: `<vault>/metadata/authorization.db`
- Intake workspace: `<workspace>/authorization.db`

The two are separate, so an actor needs enrolling in each one they use. Until its database is bootstrapped, a vault or workspace denies everyone. That includes vaults created before this engine existed.

```bash
cargo run -p hideeyesaw-policy -- <authorization-db> <command.json|->
```

```json
{"command": "bootstrap", "administrators": ["alice", "bob"]}
```

Bootstrap works once, on a database with no subjects. It needs two different people because each approves the other's high-impact changes. If fewer than two active administrators remain, nobody can grant access any more, so enrol a third before you disable one.

Enrolling someone takes three steps after `register_subject`:

```json
{"command": "grant_scope", "actor_id": "alice", "subject_id": "carol", "roles": ["analyst"], "cases": ["CASE-1"]}
{"command": "approve", "actor_id": "bob", "decide_id": "<approval id from the error>", "reason": "joins the case"}
{"command": "grant_scope", "actor_id": "alice", "approval_id": "<same id>", "subject_id": "carol", "roles": ["analyst"], "cases": ["CASE-1"]}
```

## Callers

A caller gives an `actor_id`, plus an `approval_id` when repeating an approved operation. Type, status, roles and cases come from the subject directory and never from the request.

**The engine does not authenticate callers.** It trusts the host process, or the operating-system user running a CLI, to state the right `actor_id`. Someone who can run the CLI against a database can claim any identity in it, including both the requester and the approver. Protect these files with operating-system permissions, and put real authentication in front of any network service built on the engine.

## Baseline policies

| Role | Actions |
|---|---|
| `administrator` | `user.create`, `user.assign_scope`, `user.revoke_scope`, `user.disable`; all `policy.*`; `decision_log.read`, `decision_log.export`, `decision_log.archive`; `vault.inspect`, `vault.configure`, `vault.repair`; `approval.read`, `approval.decide` |
| `analyst` | `evidence.ingest`, `evidence.read`, `evidence.inspect`, `evidence.annotate`, `evidence.verify` |
| `custodian` | `evidence.inspect`, `evidence.verify`, `evidence.seal`, `evidence.export`, `evidence.archive`, `evidence.retain`, `evidence.release`, `evidence.reject` |
| `reviewer` | `approval.read`, `approval.decide`, `job.approve` |
| `ingest_service` | `evidence.ingest` |
| anyone | `approval.cancel`, on their own requests |

Administrators have no access to evidence. Nobody can grant access to themselves.

## Scope

Access to a resource also needs one of these: owning it, membership of its case, or an explicit scope for it. Evidence and cases that have neither owner nor case are out of everyone's reach. Quarantined evidence also needs a policy with the condition `quarantine_access: true`; in the baseline only the custodian's inspect, release and reject have it.

## Where it is enforced

| Operation | Action |
|---|---|
| Vault and intake: add content | `evidence.ingest` |
| Vault: return content | `evidence.read` |
| Vault: metadata, listings, custody reports; intake: list quarantine | `evidence.inspect` |
| Vault: verify content or a custody chain | `evidence.verify` |
| Vault: seal, export, archive, retain, annotate | the matching `evidence.*` |
| Intake: release or reject quarantined input | `evidence.release`, `evidence.reject` |
| Vault-wide inspection, encryption settings, repair | `vault.inspect`, `vault.configure`, `vault.repair` |
| Jobs: decide the gate before Remediate, Update or Recover | `job.approve`, by someone other than the job's creator |
| Users, policies, approvals, decision log | the matching action |

The remaining `case.*`, `job.*`, `device.*` and `update.*` actions are defined, evaluated and tested, but no HideEyeSaw service performs those operations yet. A service that adds one must call the evaluator first. The operator console makes no authorization decisions.

## Policy source of truth

The domain `Policy` entity (`schemas/policy/v1`) remains the single source of truth.

| Prompt 07 concept | Policy field |
|---|---|
| `policy_id` | `id` |
| `subject_selector` | `subject` |
| `resource_selector` | `resource` |
| obligations / approval / validity / reason | optional additive fields (also readable from `conditions` for legacy rows) |

Only `lifecycle_state=active` policies within `valid_from`/`expires_at` authorize access.

## Policy lifecycle

1. `create_policy` stores a draft. The engine sets its id, version, author and state.
2. `review_policy` needs someone other than the author. Revising a draft clears the review.
3. `activate_policy` needs the review and an approval.
4. `suspend_policy`, `revoke_policy` and `rollback_policy_version` need an approval. `archive_policy` does not.

Every revision is kept. Rollback takes a version number, copies that stored version into a new one, and refuses versions that were never active. `simulate_policy` evaluates a hypothetical request without creating approvals; the simulation itself is authorized and logged.

## Evaluation order

1. Validate the request, using the engine's clock. Requests older than five minutes are stale.
2. Apply resource guards: revoked device or update, failed integrity, sealed evidence
3. Apply the AI agent boundary
4. Check scope and privilege escalation
5. Match active policies and evaluate their conditions
6. Resolve conflicts: deny wins, then a required approval, then allow by priority. A higher-priority allow does not cancel a required approval.
7. Require an approval if a policy or the action itself calls for one
8. Refuse a reused request nonce, then consume the approval
9. Write the decision to the log
