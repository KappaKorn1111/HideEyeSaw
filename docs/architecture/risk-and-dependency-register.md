# Table 2 — Risk Register (R-001 through R-012) and Dependency Register

## Risk Register

| ID | Risk | Impact | Likelihood | Mitigation | Owner |
|---|---|---|---|---|---|
| **R-001** | Accidental introduction of offensive capability | Critical | Medium | Fortress prohibited-capability gates, security scanner, PR rejection rules | Security |
| **R-002** | Evidence integrity loss or silent mutation | Critical | Low | Immutable intake, sealed evidence hashes, access audit events | Core |
| **R-003** | AI autonomous high-impact action | Critical | Medium | Approval state machine; reject AI self-approval | Orchestration |
| **R-004** | Unsigned or tampered firmware installed | Critical | Medium | Signature + hash validation; CI/firmware/virtual rejection tests | Firmware |
| **R-005** | Missing rollback after failed update | High | Medium | Rollback requirement enforcement; virtual rollback scenarios | Firmware |
| **R-006** | Sandbox escape / host credential exposure | Critical | Low | Offline snapshot sandboxes; never mount host secrets | Security |
| **R-007** | Schema drift breaking interchange | High | Medium | Versioned schemas, compatibility checks, unknown-field rejection | Schemas |
| **R-008** | Non-reproducible builds | High | Medium | Lockfiles, pinned toolchain, firmware build metadata contract | Build |
| **R-009** | Secret leakage into git history | Critical | Medium | `.gitignore`, pre-commit security scan, CI security job | Security |
| **R-010** | Dependency with incompatible license or abandoned maintenance | High | Medium | Dependency review checklist (below) before adding packages | Maintainers |
| **R-011** | False confidence from scoring misuse | Medium | Medium | Bounds checks, weight unit tests, report fact/inference separation | Scoring |
| **R-012** | QEMU/Renode unavailable in contributor environments | Medium | High | Honest availability probe; deterministic in-process simulator for contracts | Virtual HW |
| **R-013** | Evidence vault integrity loss, silent overwrite, or encryption downgrade | Critical | Low | CAS + transactional metadata, append-only CoC, required AEAD, fail-closed key provider, no hash auto-repair | Vault |
| **R-014** | Authorization bypass, AI self-permission, or silent policy fallback | Critical | Medium | Deny-by-default evaluator, server-side vault/intake/job-gate enforcement, AI boundary, append-only decision logs, approval binding. Residual: callers are not authenticated; the log's hash chain has no key | Policy |

## Dependency Register

Dependencies may be added only after review against **all 7 criteria**:

1. **License compatibility** with Apache-2.0 project licensing posture
2. **Security history** (known critical unresolved vulns are disqualifying)
3. **Maintenance status** (active maintainers / recent releases)
4. **Reproducibility** (lockfile-friendly, deterministic builds)
5. **Required privileges** (prefer least privilege; reject deps needing ambient host secrets)
6. **Data-handling behavior** (no unexpected network exfiltration defaults)
7. **Offline compatibility** (must not require mandatory cloud calls for core paths)

### Current foundation dependencies (initial)

| Ecosystem | Package | Purpose | Notes |
|---|---|---|---|
| Rust | `serde`, `serde_json` | Serialization | Lockfile pinned |
| Rust | `sha2`, `hex` | Hashing | Lockfile pinned |
| Rust | `thiserror` | Error types | Lockfile pinned |
| Rust | `chrono` | Timestamps | Clock/std/serde features only |
| Rust | `chacha20poly1305`, `rand`, `zeroize` | Vault AEAD encryption-at-rest | Pinned for Rust 1.83; no custom crypto |
| Rust | `tempfile` | Vault/path unit tests | Dev-only |
| TS | `react`, `react-dom` | Console UI | pnpm lockfile pinned |
| TS | `vite`, `vitest`, `typescript`, `eslint`, `prettier` | Console toolchain | Dev-only |
| Python | `jsonschema` | Schema validation scripts | Pinned in CI |

### Adding a dependency

1. Document the seven-criteria review in the PR.
2. Prefer existing workspace dependencies.
3. Update lockfiles (`Cargo.lock` / `pnpm-lock.yaml`).
4. Ensure `make security-check` and relevant unit/integration tests pass.
