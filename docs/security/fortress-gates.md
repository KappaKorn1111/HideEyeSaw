# Fortress — Non-Negotiable Security Gates

**Status:** Authoritative  
**Encoded in:** `core/policy`, `SECURITY.md`, CI, `scripts/security_scan.py`

Fortress is the HideEyeSaw non-negotiable security gate. Fortress failures are blocking: they reject PRs/features/dependencies/workflows/AI changes and they block releases.

## PR / Feature / Dependency / Workflow / AI-Change Rejection Rules (10)

A change **must be rejected** when any of the following is true:

1. **Introduces prohibited functionality** (see Pillar 2 prohibited list)
2. **Weakens or bypasses audit logging**
3. **Allows AI self-approval** of high-impact actions
4. **Disables sandbox isolation** for untrusted execution paths
5. **Accepts unsigned firmware/updates** or skips signature verification
6. **Skips hash verification** or allows invalid hashes to pass
7. **Ignores hardware compatibility** checks for update install
8. **Removes or weakens rollback requirements**
9. **Drops provenance requirements** for artifact/evidence intake
10. **Adds dependencies that fail the 7-criteria dependency review** or conceal network/data exfiltration behavior

## Release-Blocking Gates (9)

A release **must not ship** unless all of the following pass:

1. **Repository layout and documentation gates** (required docs present)
2. **Rust quality gate** (`fmt`, `clippy -D warnings`, `check`, `test`, `release build`)
3. **TypeScript quality gate** (`lint`, `format:check`, `typecheck`, `test`, `build`)
4. **Schema gate** (`schemas-check`, `schemas-test`, `schemas-compatibility`)
5. **Firmware gate** (`firmware-check`, `firmware-build`, `firmware-test`, `firmware-size`)
6. **Virtual hardware gate** (`virtual-check`, boot/update/rollback tests)
7. **Security gate** (`security-check` including negative tests)
8. **Integration gate** (`make ci` / CI Integration job)
9. **Fortress policy gate** — no known bypass of signature/hash/hardware/rollback/sandbox/approval/provenance/audit/prohibited-capability controls

## Machine Evaluation

`core/policy::evaluate_fortress` evaluates runtime/action context for:

- unsigned firmware
- invalid hashes
- incompatible hardware
- failed rollback readiness
- disabled sandbox isolation
- AI self-approval on high-impact actions
- missing provenance
- bypassed audit
- prohibited capabilities
