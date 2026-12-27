# Architecture — HideEyeSaw

## System Boundaries

HideEyeSaw is a monorepo with strict ownership boundaries. Packages may integrate only through explicit schemas, typed APIs, or documented manifests — never by silently reaching into another package’s internals.

| Area | Path | Responsibility |
|---|---|---|
| Defensive core | `core/*` | Domain model, evidence, local vault, detection, timeline, scoring, policy, orchestration, reporting, update validation |
| Operator console | `console/` | Terminal-inspired accessible shell: Analysis/Engineering/Cases/Evidence/Lab/Updates |
| Firmware | `firmware/` | Target manifests, boot metadata, SWUpdate definitions, deterministic build metadata |
| Virtual hardware | `virtual-hardware/` | Device definitions, QEMU/Renode descriptors, scenario harness |
| Rules | `rules/` | Sigma + `custom/` detection rules, rule schemas, fixtures |
| Data schemas | `schemas/` | Draft 2020-12 contracts (`urn:hideeyesaw:schema:<entity>:v1`) + shared definitions |
| Tests | `tests/` | Integration, e2e, security, regression, fixtures |
| Scripts | `scripts/` | Fail-closed automation for schemas/firmware/virtual/security |
| Docs | `docs/` | Charter, security, operations, ADRs |

## Component Responsibilities

- **domain** — Prompt 03 entity SSOT: schemas-aligned models, lifecycle transitions, canonical hashing, evidence sealing, SQLite sealed-immutability
- **artifact-intake** — secure multi-format intake (EVTX/JSON/XML/ZIP/CSV/directory), quarantine, normalized manifests, resource limits, vault hand-off, plus authorized EVTX normalize/export (`normalize`)
- **evidence** — seal, verify, access audit events
- **vault** — local evidence vault: CAS blobs, SQLite metadata, CoC, duplicates, encryption-at-rest, recovery
- **detection** — rule pre-validation, evidence-linked results
- **timeline** — normalize, deterministic sort, correlate
- **scoring** — Prompt 01 priority/confidence formula
- **policy** — deny-by-default ABAC authorization engine, human approvals, decision logs, plus Fortress gate evaluator
- **orchestration** — operating loop + approval state machine; gate decisions are authorized by `policy`
- **reporting** — facts / inferences / uncertainty / AI-assisted labels
- **update-validation** — SWUpdate signature/hash/hardware/rollback contract

## Data Flows

```text
Artifact bytes / archive / directory + authorization
  -> artifact-intake (detect, hash, limit, parse-as-data, manifest)
  -> quarantine (read but refused) OR rejected (never read safely) OR accepted path
  -> vault ingest (stream sha256, CAS store, encrypt-at-rest, CoC)
  -> domain Artifact validation
  -> evidence (seal + audit)
  -> detection / timeline / scoring
  -> reporting (labeled statements)
  -> orchestration review
  -> (human approval) remediate / update / recover
  -> update-validation + virtual-hardware verification
```

## Evidence Lifecycle

1. Collect under authorization
2. Hash and preserve (intake)
3. Observe → review → seal Evidence with canonical `sealed_record_hash`
4. Analyze / detect / score with citations
5. Corrections create a new Evidence record (`supersedes_id`); sealed originals are immutable at application and SQLite layers
6. Review and retain per policy; export only with audited justification

See `docs/domain/` and ADR 0006.

## Firmware / Update Lifecycle

1. Build firmware metadata + payload (deterministic record)
2. Sign and hash package
3. Validate hardware compatibility and rollback readiness
4. Exercise virtual scenarios (install / reject / interrupt / rollback)
5. Require human approval for production update
6. Verify health; roll back on failure

## Operator Console Shell

The TypeScript console (`console/`) provides:

- Application shell with header, responsive navigation, main content, and status bar
- Centralized status mapping (label + icon + description; color never alone)
- Shared loading / empty / error / offline / unauthorized / not-found states
- Domain validation at the API boundary; safe error redaction
- Keyboard navigation, focus management, and accessibility tests

See `docs/console/console-shell.md`, `docs/console/accessibility.md`, and ADR 0007.

## AI Permissions

AI systems may:

- Propose detections, code changes, firmware patches, and report language
- Assist analysts inside the console/workflows
- Request additional permissions and human approval

AI systems may **not**:

- Grant or modify their own permissions, roles, or scopes
- Approve high-impact actions (or any approval request)
- Sign updates or access private signing keys
- Install updates without authorized human approval
- Disable Fortress gates, audit logging, or default-deny
- Bypass the authorization evaluator or provenance requirements
- Export protected evidence without human approval

See `docs/policy/ai-permissions.md` and ADR 0010.

## Human Approval Points

Mandatory human approval before:

- `Remediate`
- `Update`
- `Recover`
- Enabling controlled untrusted execution sandboxes

## Failure and Recovery Behavior

- Validation failures fail closed (non-zero exit, rejected decision)
- Update interruption or post-update health failure triggers rollback to previous slot
- Missing QEMU/Renode is reported honestly; contract tests still run via deterministic simulator
- Security scanner findings block commits/CI
