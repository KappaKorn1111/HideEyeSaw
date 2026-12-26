# MVP Requirements and Acceptance Criteria (Pillar 3)

**Status:** Authoritative for Prompt 01 / Prompt 02 foundation  
**Product:** HideEyeSaw

## MVP Functional Requirement Areas (18)

1. **Artifact intake** with SHA-256 hashing and provenance validation
2. **Evidence sealing** with integrity verification and access audit events
3. **Detection rule metadata validation** before execution/enablement
4. **Evidence-linked detection results** (no orphan detections)
5. **Timeline normalization** with deterministic sort/correlation
6. **Priority/confidence scoring** using the Prompt 01 formula and weights
7. **Fortress policy evaluation** for high-risk actions and update paths
8. **Operating-loop orchestration** with human approval gates
9. **Reporting model** separating facts, inferences, uncertainty, and AI-assisted labels
10. **SWUpdate manifest validation** (signature, hash, hardware, rollback)
11. **Operator console shell** presenting boundaries, loop status, and Fortress summary
12. **Versioned JSON schemas** with unknown-field rejection
13. **Firmware foundational manifests** (targets, boot, SWUpdate metadata)
14. **Deterministic firmware build metadata** recording toolchain/revision/config/arch/timestamp/deps/hash
15. **Virtual-hardware scenarios** for boot, update install/reject, interrupt, rollback
16. **Repository security scanning** for secrets, private keys, and prohibited content
17. **Makefile + scripts** providing reproducible local gates
18. **CI workflows** covering repository, Rust, TypeScript, schemas, firmware, virtual hardware, security, integration, and documentation

## MVP Acceptance Criteria (20)

| ID | Criterion | Verification |
|---|---|---|
| AC-01 | Product charter documents mission, shared core, loop, 10 principles, scoring model | Docs review |
| AC-02 | Boundaries doc lists 8 authorized uses, 15 prohibitions, 10 privacy rules, 8 sandbox rules | Docs review |
| AC-03 | Decision log D-001..D-010 and risk register R-001..R-012 present | Docs review |
| AC-04 | Fortress rejection rules (10) and release-blocking gates (9) documented and encoded | Docs + `core/policy` + `SECURITY.md` |
| AC-05 | Monorepo layout matches Prompt 02 structure with strict boundaries | Tree + CI repository job |
| AC-06 | Rust workspace uses pinned toolchain, lockfile, and forbids `unsafe_code` | `rust-toolchain.toml`, `Cargo.toml`, CI |
| AC-07 | Each of 9 `core/` crates has real domain logic and unit tests | `cargo test --workspace` |
| AC-08 | Scoring implements exact Prompt 01 weights (25/25/20/15/10/5) | `core/scoring` tests |
| AC-09 | `cargo fmt/clippy/check/test/build --release` pass | CI Rust job / `make check` + `make build` |
| AC-10 | TypeScript console is strict-mode, linted, tested, and production-buildable | `pnpm` scripts / CI |
| AC-11 | `pnpm-lock.yaml` committed; `pnpm install --frozen-lockfile` works | CI TypeScript job |
| AC-12 | JSON schemas are versioned and reject unknown fields | `make schemas-*` |
| AC-13 | Valid fixtures pass and invalid fixtures fail schema validation | `make schemas-test` |
| AC-14 | Firmware check/build/test/size targets work; build metadata is complete | `make firmware-*` |
| AC-15 | Virtual harness covers boot/update/rollback contracts and reports emulator availability honestly | `make virtual-*` |
| AC-16 | Makefile exposes all required targets | `Makefile` review |
| AC-17 | Scripts use `set -euo pipefail`, print commands, fail closed, no hidden fallbacks | Script review + execution |
| AC-18 | CI includes all 9 required jobs with pinned actions and artifact uploads | `.github/workflows/ci.yml` |
| AC-19 | Root docs + five ADRs exist with required sections | Docs CI job |
| AC-20 | Security scanner rejects credentials, private keys, and prohibited content (negative tests) | `make security-check` |

## Prompt 02 Acceptance Criteria Checklist (18)

Used before opening/merging the foundation PR:

1. Exact monorepo directory layout established
2. Rust workspace + 9 real crates + required cargo commands pass
3. TypeScript console + required pnpm commands pass
4. Versioned schemas + schema make targets pass
5. Firmware manifests + firmware make targets pass
6. Virtual hardware descriptors + virtual make targets pass
7. Makefile implements every required target
8. Scripts are fail-closed and reproducible on clean checkout
9. CI implements 9 jobs with artifacts
10. README/CONTRIBUTING/ARCHITECTURE/SECURITY complete
11. ADRs 0001–0005 complete
12. `.gitignore` / `.gitattributes` / `.editorconfig` present
13. Security scanning wired into `make security-check`, pre-commit, and CI
14. Negative security tests prove non-zero rejection
15. No placeholder/fake silent fallbacks in core logic
16. No offensive capabilities introduced
17. Decision D-002 naming respected (`HideEyeSaw`, custom rules under `rules/custom/`)
18. Documentation covers Prompt 01 pillars, tables, and Fortress gates
