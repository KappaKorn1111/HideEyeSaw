# HideEyeSaw

HideEyeSaw is a **local-first defensive security** platform for authorized malware research, forensic analysis, firmware engineering, and secure-update validation. It combines evidence preservation, detection-rule automation, AI-assisted development (without autonomous authority), virtual hardware testing, SWUpdate-based delivery, rollback/recovery, and privacy-preserving auditability.

> Defensive use only. See [`SECURITY.md`](SECURITY.md) and [`docs/security/boundaries-and-privacy.md`](docs/security/boundaries-and-privacy.md).

## Defensive-Use Boundaries

- Authorized lab/forensic/firmware work only
- No credential harvesting, phishing, propagation, C2, exfiltration, covert surveillance, or unauthorized scanning
- Human approval required for Remediate / Update / Recover
- Signed, hashed, hardware-compatible, rollback-ready updates only

## Supported Development Environments

- Linux (primary CI and local target)
- macOS developer workstations (without assuming QEMU/Renode are installed)
- Rust **1.83.0** (pinned in `rust-toolchain.toml`)
- Node.js **20+** with **pnpm 10.33.x**
- Python **3.12+** with `jsonschema` for schema scripts

QEMU and Renode are optional for descriptor validation. The virtual-hardware harness reports availability honestly and runs deterministic contract simulations regardless.

## Setup

```bash
git clone https://github.com/KappaKorn1111/HideEyeSaw.git
cd HideEyeSaw
make setup
```

`make setup` installs JS deps with `pnpm install --frozen-lockfile`, verifies Python `jsonschema`, and points git hooks at `.githooks` (runs `security-check` on commit).

## Primary Commands

| Command | Purpose |
|---|---|
| `make check` | Format/lint/type/schema/firmware/virtual/security gates |
| `make test` | Rust + TS + schemas + virtual + security tests |
| `make build` | Rust release + console production build + firmware metadata |
| `make ci` | Full local CI gate |
| `make security-check` | Secret/key/prohibited-content scan + negative tests |

### Rust

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check --workspace --all-targets --all-features
cargo test --workspace --all-targets
cargo build --workspace --release
```

### TypeScript

```bash
pnpm install --frozen-lockfile
pnpm lint
pnpm format:check
pnpm typecheck
pnpm test
pnpm build
```

### Schemas / Firmware / Virtual

```bash
make schemas-check schemas-test schemas-compatibility schemas-migrate
make firmware-check firmware-build firmware-test firmware-size
make virtual-check virtual-boot-test virtual-update-test virtual-rollback-test
```

## Repository Structure

```text
core/                 Rust defensive core crates (domain, vault, artifact-intake, …)
console/              TypeScript operator console + domain validators
firmware/             Target/boot/update metadata + build metadata
virtual-hardware/     Device defs, QEMU/Renode descriptors, scenarios
rules/                Sigma + custom rules and rule schemas
docs/intake/           Secure multi-format intake + quarantine + manifest docs
docs/normalize/       EVTX normalize/export contracts (Prompt 08)
docs/policy/          Authorization, approvals, AI permissions, decision logs
schemas/              Draft 2020-12 domain schemas (urn:hideeyesaw:schema:…:v1)
tests/                Integration/e2e/security/regression + compatibility fixtures
scripts/              Fail-closed automation
docs/                 Charter, domain model, security, ADRs, operations
.github/workflows/    CI
```

## Documentation Map

- Product charter: `docs/architecture/product-charter.md`
- MVP requirements: `docs/architecture/mvp-requirements.md`
- Domain model: `docs/domain/domain-model.md`
- Schema versioning: `docs/domain/schema-versioning.md`
- Evidence immutability: `docs/domain/evidence-immutability.md`
- Console shell: `docs/console/console-shell.md`
- Console accessibility: `docs/console/accessibility.md`
- Decision log: `docs/architecture/decision-log.md`
- Risk/dependency register: `docs/architecture/risk-and-dependency-register.md`
- Architecture: `ARCHITECTURE.md`
- Security / Fortress: `SECURITY.md`, `docs/security/`
- Authorization / policy: `docs/policy/`
- ADRs: `docs/decisions/`

## License

Apache-2.0 (see package manifests).
