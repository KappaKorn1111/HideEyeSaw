# HideEyeSaw Local Evidence Vault

The local evidence vault stores authorized artifact and evidence metadata while preserving integrity, provenance, chain of custody, duplicate relationships, timestamps, lifecycle state, encryption-at-rest configuration, auditability, and safe recovery after interruption.

## Storage layout

```text
vault/
├── metadata/vault.db      # SQLite metadata (transactional)
├── metadata/authorization.db  # subjects, policies, approvals, decision log
├── blobs/<aa>/<bb>/<sha256>
├── temporary/             # incomplete ingest staging
├── quarantine/
├── exports/
├── audit/
└── manifests/
```

Content identity is the plaintext SHA-256 digest. Original filenames are metadata only. Incoming bytes are written to `temporary/`, validated, then atomically placed under `blobs/`. Existing blobs are never overwritten; duplicates record a relationship to the canonical object.

## Operations

| Operation | Purpose |
|---|---|
| `initialize_vault` | Create layout, metadata DB, encryption config; refused on an existing vault |
| `configure_encryption` | Update encryption config (no silent downgrade) |
| `ingest_artifact` | Validate, hash, encrypt, store, audit |
| `verify_artifact` | Re-hash stored content; quarantine on mismatch |
| `retrieve_artifact` / `retrieve_metadata` | Audited access |
| `list_artifacts` / `list_evidence` / `list_duplicates` | Inventory |
| `locate_duplicate` | Find duplicate relationships by digest |
| `create_chain_event` | Append chain-of-custody event |
| `seal_evidence` | Domain seal + vault sealed lifecycle |
| `export_evidence` | Justified export package |
| `archive_artifact` | Retention archive transition |
| `validate_chain` / `validate_vault` | Read-only integrity reports |
| `repair_incomplete_ingest` | Explicit recovery (`discard` / `report`) |

Every operation is authorized against the caller's registered subject; `docs/policy/authorization.md` lists the action each one needs. Sealing, exporting and changing encryption settings also need an approval.

An artifact's case is its stored `authorization_scope`, with an optional `case:` prefix. Listings leave out artifacts of other cases. When content being ingested already exists in another case, the result says it is a duplicate but does not name the other artifact.

## Fortress rejection

Evidence is rejected before validated storage when SHA-256, source, provenance, timestamps, size, type, media type, or schema version are missing/invalid; when measured size or hash mismatches; when the source is unapproved; when encryption is required but unavailable; or when chain data is incomplete. Rejected material stays outside validated storage and generates audit events. Missing metadata is never guessed.

## CLI

```bash
cargo run -p hideeyesaw-vault --bin hideeyesaw-vault -- /path/to/vault --key-file /path/to/key <command.json|->
```

The key file holds 32 raw bytes or 64 hex characters, is readable only by its owner, and must be kept outside the vault. Use the same file for `hideeyesaw-intake` (`vault_key_file`). Without `--key-file` the key is random and lasts for one run, so an encrypted vault cannot be read afterwards.

Commands are typed `VaultCommand` documents that name their `actor_id`. `initialize_vault` also takes `administrators`, at least two people, and bootstraps the authorization database. An operation that needs approval fails with an `approval_id`; approve it with `hideeyesaw-policy`, then repeat it with that id. Results are `CommandResult` JSON without secrets or raw evidence content in retrieve summaries.
