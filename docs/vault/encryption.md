# HideEyeSaw Vault Encryption Configuration

## Default

Production vaults use **encryption required**. Algorithm: `chacha20-poly1305` (AEAD with associated data binding the blob digest).

## Configuration fields (no secrets)

- `encryption_enabled`
- `encryption_mode`: `required` | `optional` | `disabled_for_synthetic_fixtures`
- `algorithm_identifier`
- `key_reference` (identifier only)
- `key_provider`
- `key_rotation_version`
- `encryption_status`
- `allow_plaintext_synthetic_fixtures`
- `production`

## Key management

- Keys come from an approved `KeyProvider` (OS key store, hardware-backed store, external provider, or secure in-memory injection for tests).
- Key material is never written beside the vault, into configuration files, logs, metadata, or fixtures.
- Fail closed when required encryption cannot obtain a key.
- Silent downgrade from encrypted → plaintext is rejected.
- Synthetic fixture plaintext requires `allow_plaintext_synthetic_fixtures=true`, `production=false`, and mode `disabled_for_synthetic_fixtures`.

## Exports

When encryption is required, export packages are encrypted. Unencrypted exports are rejected outside explicit synthetic fixture mode.
