# Security Policy — HideEyeSaw

## Threat Model (Summary)

HideEyeSaw handles potentially malicious samples, forensic evidence, firmware images, and signing metadata. Primary threats include:

- Accidental introduction of offensive capability
- Evidence tampering or integrity loss
- Secret / signing-key exposure to logs, AI runtimes, or git
- Installation of unsigned, hash-invalid, or hardware-incompatible updates
- Sandbox escape into host credentials or production systems
- AI systems approving high-impact actions without a human

## Secret-Handling Rules

- Never commit private keys, `.pem`/`.p12`/`.pfx`/`.key` material, or cloud credentials.
- Never pass signing keys or raw secrets into AI coding-agent context.
- Use environment isolation and local secret stores outside the repository.
- Rotate immediately on suspected exposure and treat git history as hostile until proven clean.

## Evidence-Protection Rules

- Hash on intake; seal evidence with integrity digests.
- Run multi-format intake (`core/artifact-intake`) as data-only: never execute imported files, archive members, macros, formulas, or external XML entities/DTDs; quarantine unsupported or suspicious inputs outside trusted storage.
- Store authorized content in the local HideEyeSaw evidence vault (`core/vault`) with content-addressed SHA-256 blobs, append-only chain of custody, and required encryption at rest in production.
- Record access audit events for metadata view, content read, export, and verify.
- Prefer local-first storage; no cloud upload by default.
- Preserve provenance; reject missing integrity metadata via Fortress (never guess).
- Never store plaintext keys beside the vault, in logs, fixtures, or metadata.

## Sandbox Requirements

Untrusted execution must be offline by default, snapshot-based, resource-limited, non-persistent, isolated from host credentials and production systems, filesystem-restricted, and explicitly human-approved before enablement. See `docs/security/boundaries-and-privacy.md`.

## Update-Signing Policy

- SWUpdate packages must present a valid signature.
- Payload SHA-256 must match.
- Hardware compatibility must pass.
- Rollback reference must exist and be tested.
- Unsigned / invalid / incompatible / non-rollbackable packages are rejected.

## Prohibited Functionality

HideEyeSaw rejects credential harvesting, phishing, malware propagation, offensive persistence/evasion, exploitation tooling, C2, exfiltration, covert surveillance, unauthorized scanning, ransomware builders, third-party control bypass kits, unauthorized access helpers, packaging of live malware into product artifacts, and AI self-approval of high-impact actions.

## Fortress Gates

See `docs/security/fortress-gates.md` for:

- **10 rejection rules** for PRs/features/dependencies/workflows/AI changes
- **9 release-blocking gates**

Runtime Fortress evaluation and deny-by-default ABAC authorization are implemented in `core/policy` (see `docs/policy/` and ADR 0010). AI self-permission attempts fail closed and are decision-logged. The engine trusts its host process to identify the caller, and its decision log detects edits but not a full rebuild by someone who can write to the file; see `docs/policy/authorization.md` and `docs/policy/decision-logs.md`.

## Vulnerability Reporting

Report suspected vulnerabilities privately to the repository maintainers via GitHub Security Advisories (preferred) or a private maintainer contact channel. Do not open public issues for active exploitation details.

Include:

1. Affected component and version/commit
2. Impact assessment
3. Reproduction in a local offline lab only
4. Any known mitigations

Maintainers will acknowledge and coordinate remediation. Do not attach live malware samples to reports; provide hashes and offline reproduction notes instead.
