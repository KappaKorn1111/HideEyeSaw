# HideEyeSaw Product Charter (Pillar 1)

**Status:** Authoritative  
**Decision:** D-002 — Project name is `HideEyeSaw`  
**Audience:** Contributors, security reviewers, operators

## Mission

HideEyeSaw is a **local-first** defensive security, malware-research, forensic-analysis, firmware-engineering, and secure-update platform. It combines:

- Authorized malware and forensic research
- Evidence preservation and analysis
- Detection-rule automation
- AI-assisted code and firmware development
- Virtual hardware testing
- Secure boot and update validation
- SWUpdate-based delivery
- Rollback and recovery
- Auditability and privacy protection

HideEyeSaw is built for **authorized defensive work only**. It does not provide offensive capability.

## Shared Core

All product surfaces share one defensive core:

| Capability | Responsibility |
|---|---|
| Evidence management | Intake, sealing, integrity, retention, access audit |
| Policy enforcement | Fortress gates, authorized-use boundaries |
| Job orchestration | Primary operating loop and approval gates |
| Detection and scoring | Rule validation, evidence-linked results, priority scoring |
| Timeline correlation | Chronological normalization and deterministic correlation |
| AI-assisted analysis | Suggestions without autonomous authority |
| Build and test coordination | Reproducible software/firmware build orchestration |
| Firmware / update validation | Signature, hash, hardware compatibility, rollback |
| Audit logging | Non-bypassable security-relevant event records |
| Human approval gates | Mandatory for high-impact remediation, update, recover |

## Primary Operating Loop

```text
Collect -> Hash and preserve -> Normalize -> Analyze -> Detect -> Score
  -> Review -> Remediate -> Update -> Verify -> Recover
```

High-impact stages (`Remediate`, `Update`, `Recover`) require an explicit human approval decision before progression.

## Design Principles

1. **Local-first operation** — Primary workflows run on local/trusted infrastructure without mandatory cloud dependency.
2. **Privacy by default** — Minimize collection, retain only what is authorized, and avoid silent telemetry.
3. **Evidence before conclusions** — Facts are sealed and cited before inferences or scores are treated as actionable.
4. **Human approval for high-impact actions** — Remediation, update installation, and recovery require human gates.
5. **AI assistance without autonomous authority** — Models may propose; they may not approve, sign, or self-authorize.
6. **Software-first development before hardware** — Validate logic, schemas, and policies in software and virtual targets before physical deployment.
7. **Signed and verified updates** — Unsigned or hash-invalid packages are rejected.
8. **Deterministic and reproducible builds** — Build metadata records toolchain, revision, configuration, architecture, timestamp, dependencies, and output hash.
9. **Fail-safe recovery** — Rollback capability is mandatory for update paths.
10. **No offensive functionality** — Credential harvesting, phishing, propagation, persistence implants, evasion kits, exploitation tooling, C2, exfiltration, covert surveillance, and unauthorized scanning are prohibited.

## Evidence and Scoring Model

### Priority

```text
priority = severity * confidence * asset_importance
```

All three factors are unit-interval values in `[0.0, 1.0]`.

### Confidence Weights

| Factor | Weight |
|---|---|
| Evidence provenance | 25% |
| Detection-rule agreement | 25% |
| Behavioral evidence | 20% |
| Timeline coherence | 15% |
| Artifact integrity | 10% |
| Analyst validation | 5% |

Weights sum to 100%. Implementation lives in `core/scoring` and must remain bit-compatible with this charter.

## Related Documents

- [MVP requirements](mvp-requirements.md)
- [Boundaries and privacy](../security/boundaries-and-privacy.md)
- [Fortress gates](../security/fortress-gates.md)
- [Decision log](decision-log.md)
- [Risk and dependency register](risk-and-dependency-register.md)
