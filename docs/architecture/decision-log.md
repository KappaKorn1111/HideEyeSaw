# Table 1 — Decision Log (D-001 through D-010)

| ID | Decision | Rationale | Status | Date |
|---|---|---|---|---|
| **D-001** | HideEyeSaw is a defensive-only platform; offensive capabilities are out of scope and rejected by Fortress. | Prevents dual-use drift and clarifies contributor boundaries. | Accepted | 2026-12-25 |
| **D-002** | Project name is **HideEyeSaw**. Do not invent additional unapproved project/subsystem marketing names. Custom rules live under HideEyeSaw / `rules/custom/`. | Keeps branding and package identity consistent across docs, crates, and console. | Accepted | 2026-12-25 |
| **D-003** | Local-first architecture: core workflows must function without mandatory cloud services. | Privacy, air-gapped lab compatibility, and operator control. | Accepted | 2026-12-25 |
| **D-004** | Monorepo foundation with strict package boundaries (`core`, `console`, `firmware`, `virtual-hardware`, `rules`, `schemas`, `tests`, `scripts`, `docs`). | Shared schemas/contracts with clear ownership and CI cohesion. | Accepted | 2026-12-25 |
| **D-005** | Rust implements the shared defensive core; TypeScript implements the operator console shell. | Memory/safety for evidence & policy paths; rapid UI iteration for operators. | Accepted | 2026-12-25 |
| **D-006** | Human approval is mandatory for high-impact stages: Remediate, Update, Recover. AI cannot self-approve. | Design principles 4 and 5; Fortress `AiSelfApproval` gate. | Accepted | 2026-12-25 |
| **D-007** | Scoring uses `priority = severity * confidence * asset_importance` with confidence weights 25/25/20/15/10/5. | Single auditable scoring contract across console, reports, and orchestration. | Accepted | 2026-12-25 |
| **D-008** | Updates must be signed, hash-verified, hardware-compatible, and rollback-tested before install. | Fail-safe recovery and secure-update mission requirements. | Accepted | 2026-12-25 |
| **D-009** | JSON schemas are versioned (`schema_version`) and reject unknown fields (`additionalProperties: false`). | Deterministic validation and explicit migrations. | Accepted | 2026-12-25 |
| **D-010** | CI and `make ci` are release-blocking Fortress gates; secrets/keys/prohibited content scanners are mandatory. | Repository protection and reproducible quality bar. | Accepted | 2026-12-25 |
| **D-011** | Domain entities use versioned JSON Schema Draft 2020-12 (`urn:hideeyesaw:schema:<entity>:v1`) as SSOT; UUIDv7 IDs; sealed Evidence is immutable at application and SQLite layers with audited correction-via-supersede only. | Deterministic contracts, Fortress evidence integrity, explicit migrations. | Accepted | 2026-12-26 |
| **D-012** | Operator console uses a terminal-inspired accessible shell with functional routes (Analysis, Engineering, Cases, Evidence, Lab, Updates), centralized status mapping, and Fortress “color never alone” status communication. | Keyboard/screen-reader operable UI without D-002 naming drift or color-only status. | Accepted | 2026-12-26 |
| **D-013** | Local HideEyeSaw evidence vault (`core/vault`) uses SQLite metadata + SHA-256 content-addressed blobs, required ChaCha20-Poly1305 encryption at rest in production, append-only chain-of-custody, exact duplicate detection, and explicit incomplete-ingest repair — without redefining Artifact/Evidence schemas. | Fortress integrity/privacy for local-first evidence preservation. | Accepted | 2026-12-26 |
| **D-014** | Artifact intake (`core/artifact-intake`) accepts EVTX/JSON/XML/ZIP/CSV/directories as data only. It requires an existing vault, opens files relative to directory descriptors without following links, enforces configurable limits, quarantines or rejects refused input, and uses a bounded in-house EVTX decoder. | Hostile input must not execute, escape its authorized root, or become evidence unvalidated. | Accepted | 2026-12-26 |
| **D-015** | HideEyeSaw policy authorization (`core/policy`) is deny-by-default ABAC over the domain Policy SSOT, with human approvals, AI self-permission Fortress boundary, append-only decision logs, and server-side enforcement in vault, intake and job gates — Fortress gates remain intact. | Least-privilege authorization without client-side authority or invented subsystem names (D-002). | Accepted | 2026-12-26 |
| **D-016** | EVTX normalization (`core/artifact-intake::normalize`) runs every parse and export in an authorized, audited session, accounts for every record, value and byte range it could not normalize, and commits its expected output as reviewed fixtures (ADR 0011). | Completes the Normalize step for Windows Event Logs while keeping hostile-format parsing in artifact-intake (ADR 0009 / D-014) and respecting D-002 naming. | Accepted | 2026-12-27 |

## Notes

- Detailed ADR write-ups for monorepo/Rust/console/local-first/CI/domain/console-shell/vault/intake/policy/EVTX-normalization live in `docs/decisions/`.
- Changes to accepted decisions require a new ADR and an update to this table.
