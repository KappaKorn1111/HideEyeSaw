# Authorized Use, Privacy, and Defensive-Security Boundaries (Pillar 2)

**Status:** Authoritative  
**Companion:** [`SECURITY.md`](../../SECURITY.md), [`fortress-gates.md`](fortress-gates.md)

## Authorized Use (8)

HideEyeSaw may be used only for:

1. **Authorized malware research** in an isolated, offline, snapshot-based lab against samples the operator is legally permitted to possess and analyze.
2. **Forensic analysis** of evidence collected under a valid case authorization and chain-of-custody process.
3. **Detection-rule development and validation** for defensive detection (Sigma / custom rules under HideEyeSaw governance).
4. **Evidence preservation and integrity verification** for authorized cases, including access auditing.
5. **Firmware engineering** for devices and products the operator owns or is contracted to maintain.
6. **Secure boot and update validation**, including SWUpdate package verification, hardware compatibility checks, and rollback testing.
7. **Virtual hardware testing** of boot, health, update acceptance/rejection, interruption, and rollback scenarios.
8. **AI-assisted defensive analysis and development** where humans retain approval authority for high-impact actions.

## Prohibited Functionality (15)

HideEyeSaw must not implement, package, or enable:

1. Credential harvesting or password/token theft tooling
2. Phishing kits or social-engineering delivery tooling
3. Malware propagation / worming helpers
4. Offensive persistence implant builders
5. Offensive evasion / defense-bypass kits aimed at third-party systems
6. Exploitation frameworks for unauthorized systems
7. Command-and-control (C2) server or beacon implant tooling
8. Data exfiltration pipelines or covert channels for theft
9. Covert surveillance capability against people or systems without authorization
10. Unauthorized network or host scanning
11. Ransomware builders or destructive payload factories
12. Bypass tooling for third-party security controls outside an owned lab target
13. Unauthorized access / credential stuffing helpers
14. Packaging of live malware samples into distributable product artifacts
15. Autonomous AI approval of remediation, signing, or release actions

## Privacy Requirements (10)

1. **Local-first storage** of evidence and case data by default
2. **No mandatory telemetry**; any analytics require explicit operator enablement
3. **Evidence encryption at rest** for sealed sensitive material in production deployments
4. **Access audit logging** for evidence metadata/content/export operations
5. **Data minimization** — collect only fields required for the authorized case
6. **Retention controls** — evidence records carry retention policy labels
7. **No cloud upload by default** for artifacts, evidence, or private keys
8. **Secrets never exposed to AI runtimes** (signing keys, credentials, raw secrets)
9. **Role-aware operator identity** on audit events and approval decisions
10. **Export requires justification** recorded in the access audit trail

## Sandbox Requirements (8)

Any controlled execution of untrusted samples or untrusted firmware payloads must satisfy:

1. **Offline by default** — no ambient network egress
2. **Snapshot-based** — restore to a known-good state after each run
3. **Resource-limited** — CPU, memory, storage, and process budgets enforced
4. **Non-persistent** — untrusted state does not survive beyond the sandbox lifecycle unless explicitly preserved as sealed evidence
5. **Isolated from host credentials** — no access to operator secrets or keychains
6. **Isolated from production systems** — no route to production networks or devices
7. **Restricted from unrestricted host filesystem access**
8. **Explicit human approval** before enabling any controlled execution capability

## Enforcement

Policy evaluation for these boundaries is implemented in `core/policy` (Fortress gates) and repository protection scripts under `scripts/security_scan.py`.
