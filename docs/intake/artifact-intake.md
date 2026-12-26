# HideEyeSaw Artifact Intake

The intake pipeline identifies, validates, hashes, classifies, quarantines, and normalizes authorized inputs **without executing imported content**.

## Supported formats

| Format | Detection | Parser |
|---|---|---|
| EVTX | `ElfFile\0` magic | `hideeyesaw-evtx` |
| JSON | UTF-8 object/array | `hideeyesaw-json` |
| XML | XML declaration / element (XXE/DTD disabled) | `hideeyesaw-xml` |
| ZIP | `PK` magic | `hideeyesaw-zip` |
| CSV | Text + delimiter heuristics | `hideeyesaw-csv` |
| Directory | Explicit authorized root | `hideeyesaw-directory` |

File extensions are never trusted alone.

## Intake flow

1. Receive input reference  
2. Authorize `evidence.ingest` for the actor in the declared case; a refusal ends here, before the source is read  
3. Apply path and resource limits  
4. Inspect metadata  
5. Detect actual type  
6. Calculate SHA-256  
7. Validate size/content  
8. Quarantine suspicious/unsupported inputs  
9. Parse supported content safely  
10. Generate normalized manifest  
11. Store accepted metadata/content via vault (optional hand-off)  
12. Create chain-of-custody / audit events  
13. Return structured `IntakeResult`

## Lifecycle

`received → preflight → hashing → type_detected → validating → parsing → manifest_generated → accepted`  
Validating/parsing may also transition to `quarantined` or `rejected`. Any active state may transition to `failed`.

## CLI

```bash
cargo run -p hideeyesaw-artifact-intake --bin hideeyesaw-intake -- <command.json|->
```

Commands include `intake_artifact`, `list_quarantine`, `release_quarantine`, `reject_quarantine`, and `show_limits`. All but `show_limits` take the `workspace`, whose `authorization.db` must be bootstrapped first (see `docs/policy/authorization.md`). The quarantine commands take an `actor_id`, and an `approval_id` once approved.

`authorized_root` and `allow_encrypted_archives` are limits the caller declares, not permissions.

## Vault hand-off

Accepted single files can go to an existing vault. The vault authorizes the actor again from its own database. If it refuses, does not exist, or requires encryption, the content stays at the intake layer and the result carries a warning. Intake never creates a vault. It holds no vault key, so encrypted vaults must be written through the vault itself.

## Fortress guarantees

- Never execute imported files, archive members, scripts, macros, or formulas  
- Never resolve external XML entities or DTDs  
- Never follow unsafe symlinks or write outside configured roots  
- Never extract ZIP members into the trusted vault without validation  
- Never mutate raw evidence to “make it look safe”
