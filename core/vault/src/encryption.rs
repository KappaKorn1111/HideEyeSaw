//! Authenticated encryption-at-rest using ChaCha20-Poly1305 (AEAD).
//!
//! Key material is never written beside the vault, into logs, or into metadata.
//! Only key references and non-secret encryption metadata are persisted.

use crate::error::VaultError;
use crate::types::{EncryptionMetadata, EncryptionMode, EncryptionStatus};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::Utc;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use zeroize::Zeroize;

/// Algorithm identifier recorded in metadata.
pub const ALGORITHM_CHACHA20_POLY1305: &str = "chacha20-poly1305";

/// 32-byte key material held only in memory.
#[derive(Clone)]
pub struct KeyMaterial {
    bytes: [u8; 32],
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl KeyMaterial {
    /// Construct from 32 bytes.
    ///
    /// # Errors
    /// Returns [`VaultError::Encryption`] when length is not 32.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() != 32 {
            return Err(VaultError::Encryption(
                "key material must be 32 bytes".into(),
            ));
        }
        let mut arr = [0_u8; 32];
        arr.copy_from_slice(bytes);
        Ok(Self { bytes: arr })
    }

    /// Generate random key material.
    #[must_use]
    pub fn random() -> Self {
        let mut bytes = [0_u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Borrow raw bytes (callers must not log).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyMaterial([REDACTED])")
    }
}

/// Key provider abstraction — never stores keys beside the vault.
pub trait KeyProvider: Send + Sync {
    /// Provider name recorded in metadata.
    fn name(&self) -> &str;
    /// Stable key reference / identifier (not the key).
    fn key_reference(&self) -> &str;
    /// Current rotation version.
    fn rotation_version(&self) -> u32;
    /// Obtain key material.
    ///
    /// # Errors
    /// Returns [`VaultError::KeyUnavailable`] when the provider cannot supply a key.
    fn obtain_key(&self) -> Result<KeyMaterial, VaultError>;
}

/// In-memory key provider for tests and secure user-supplied injection.
pub struct MemoryKeyProvider {
    name: String,
    key_reference: String,
    rotation_version: u32,
    key: Mutex<KeyMaterial>,
}

impl MemoryKeyProvider {
    /// Create a provider holding the given key.
    #[must_use]
    pub fn new(key_reference: impl Into<String>, key: KeyMaterial, rotation_version: u32) -> Self {
        Self {
            name: "memory".into(),
            key_reference: key_reference.into(),
            rotation_version,
            key: Mutex::new(key),
        }
    }

    /// Load a key from a private file holding 32 raw bytes or 64 hex digits.
    ///
    /// The key reference is a fingerprint of the key, so a vault can tell a wrong key file
    /// from the right one before storing anything.
    ///
    /// # Errors
    /// Returns [`VaultError::KeyUnavailable`] when the file is missing, malformed, not a
    /// regular file, or accessible to other users.
    pub fn from_key_file(path: &Path) -> Result<Self, VaultError> {
        let unavailable = |detail: &str| VaultError::KeyUnavailable(format!("key file {detail}"));
        let file = std::fs::File::open(path).map_err(|_| unavailable("cannot be opened"))?;
        let meta = file
            .metadata()
            .map_err(|_| unavailable("cannot be inspected"))?;
        if !meta.is_file() {
            return Err(unavailable("is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(unavailable("is accessible to other users"));
            }
        }
        let mut raw = Vec::new();
        file.take(128)
            .read_to_end(&mut raw)
            .map_err(|_| unavailable("cannot be read"))?;
        let bytes = if raw.len() == 32 {
            raw
        } else {
            hex::decode(raw.trim_ascii()).map_err(|_| unavailable("is malformed"))?
        };
        let key = KeyMaterial::from_bytes(&bytes).map_err(|_| unavailable("is malformed"))?;
        let mut hasher = Sha256::new();
        hasher.update(b"hideeyesaw-key-fingerprint-v1");
        hasher.update(key.as_bytes());
        let fingerprint = hex::encode(&hasher.finalize()[..8]);
        Ok(Self::new(format!("key-file:{fingerprint}"), key, 1))
    }
}

impl KeyProvider for MemoryKeyProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn key_reference(&self) -> &str {
        &self.key_reference
    }

    fn rotation_version(&self) -> u32 {
        self.rotation_version
    }

    fn obtain_key(&self) -> Result<KeyMaterial, VaultError> {
        let guard = self
            .key
            .lock()
            .map_err(|_| VaultError::KeyUnavailable("memory key lock poisoned".into()))?;
        Ok(guard.clone())
    }
}

/// Provider that always fails (simulates unavailable OS keystore).
pub struct UnavailableKeyProvider {
    key_reference: String,
}

impl UnavailableKeyProvider {
    /// Create an unavailable provider.
    #[must_use]
    pub fn new(key_reference: impl Into<String>) -> Self {
        Self {
            key_reference: key_reference.into(),
        }
    }
}

impl KeyProvider for UnavailableKeyProvider {
    fn name(&self) -> &str {
        "unavailable"
    }

    fn key_reference(&self) -> &str {
        &self.key_reference
    }

    fn rotation_version(&self) -> u32 {
        0
    }

    fn obtain_key(&self) -> Result<KeyMaterial, VaultError> {
        Err(VaultError::KeyUnavailable(
            "approved key store is unavailable".into(),
        ))
    }
}

/// Vault encryption configuration (persisted without secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionConfig {
    /// Schema version.
    pub schema_version: String,
    /// Whether encryption is enabled.
    pub encryption_enabled: bool,
    /// Mode.
    pub encryption_mode: EncryptionMode,
    /// Algorithm.
    pub algorithm_identifier: String,
    /// Key reference.
    pub key_reference: String,
    /// Key provider name.
    pub key_provider: String,
    /// Rotation version.
    pub key_rotation_version: u32,
    /// Status.
    pub encryption_status: EncryptionStatus,
    /// Explicit flag allowing plaintext synthetic fixtures only.
    pub allow_plaintext_synthetic_fixtures: bool,
    /// Production environment marker — must be true for production defaults.
    pub production: bool,
}

impl EncryptionConfig {
    /// Production default: encryption required.
    #[must_use]
    pub fn production_required(
        key_reference: impl Into<String>,
        key_provider: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: hideeyesaw_domain::SCHEMA_VERSION.to_string(),
            encryption_enabled: true,
            encryption_mode: EncryptionMode::Required,
            algorithm_identifier: ALGORITHM_CHACHA20_POLY1305.to_string(),
            key_reference: key_reference.into(),
            key_provider: key_provider.into(),
            key_rotation_version: 1,
            encryption_status: EncryptionStatus::Active,
            allow_plaintext_synthetic_fixtures: false,
            production: true,
        }
    }

    /// Synthetic fixture mode (tests only): may disable encryption when explicitly allowed.
    #[must_use]
    pub fn synthetic_fixture_plaintext() -> Self {
        Self {
            schema_version: hideeyesaw_domain::SCHEMA_VERSION.to_string(),
            encryption_enabled: false,
            encryption_mode: EncryptionMode::DisabledForSyntheticFixtures,
            algorithm_identifier: ALGORITHM_CHACHA20_POLY1305.to_string(),
            key_reference: "fixture-none".into(),
            key_provider: "none".into(),
            key_rotation_version: 0,
            encryption_status: EncryptionStatus::FixturePlaintext,
            allow_plaintext_synthetic_fixtures: true,
            production: false,
        }
    }

    /// Validate configuration invariants.
    ///
    /// # Errors
    /// Fails closed on production plaintext or accidental fixture mode in production.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.production && self.allow_plaintext_synthetic_fixtures {
            return Err(VaultError::Encryption(
                "synthetic fixture plaintext cannot be enabled in production".into(),
            ));
        }
        if self.production
            && matches!(
                self.encryption_mode,
                EncryptionMode::DisabledForSyntheticFixtures
            )
        {
            return Err(VaultError::Encryption(
                "fixture encryption mode forbidden in production".into(),
            ));
        }
        if self.encryption_mode == EncryptionMode::Required && !self.encryption_enabled {
            return Err(VaultError::Encryption(
                "encryption required but disabled".into(),
            ));
        }
        if self.encryption_mode == EncryptionMode::DisabledForSyntheticFixtures
            && !self.allow_plaintext_synthetic_fixtures
        {
            return Err(VaultError::Encryption(
                "fixture plaintext requires explicit allow flag".into(),
            ));
        }
        if self.algorithm_identifier != ALGORITHM_CHACHA20_POLY1305 && self.encryption_enabled {
            return Err(VaultError::Encryption(format!(
                "unsupported algorithm {}",
                self.algorithm_identifier
            )));
        }
        Ok(())
    }

    /// Prevent silent downgrade from encrypted to plaintext.
    ///
    /// # Errors
    /// Returns [`VaultError::EncryptionDowngrade`] when a downgrade is attempted.
    pub fn prevent_downgrade(&self, previous: &Self) -> Result<(), VaultError> {
        if previous.encryption_enabled && !self.encryption_enabled {
            return Err(VaultError::EncryptionDowngrade(
                "cannot silently disable encryption once enabled".into(),
            ));
        }
        if previous.encryption_mode == EncryptionMode::Required
            && self.encryption_mode != EncryptionMode::Required
        {
            return Err(VaultError::EncryptionDowngrade(
                "cannot downgrade from required encryption mode".into(),
            ));
        }
        Ok(())
    }
}

/// Encrypt plaintext with AEAD; associated data binds storage context.
///
/// Returns ciphertext with a random 12-byte nonce prepended.
///
/// # Errors
/// Returns encryption or key errors.
pub fn encrypt_aead(
    provider: &dyn KeyProvider,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, EncryptionMetadata), VaultError> {
    let key = provider.obtain_key()?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let mut nonce_bytes = [0_u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Encryption("AEAD encrypt failed".into()))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    let meta = EncryptionMetadata {
        encryption_enabled: true,
        encryption_mode: EncryptionMode::Required,
        algorithm_identifier: ALGORITHM_CHACHA20_POLY1305.to_string(),
        key_reference: provider.key_reference().to_string(),
        key_provider: provider.name().to_string(),
        nonce_or_iv_metadata: Some("12-byte random nonce prepended to ciphertext".into()),
        encrypted_at: Some(Utc::now()),
        key_rotation_version: provider.rotation_version(),
        encryption_status: EncryptionStatus::Active,
    };
    Ok((out, meta))
}

/// Decrypt AEAD ciphertext (nonce || ciphertext).
///
/// # Errors
/// Fails safely on incorrect keys or tampered ciphertext.
pub fn decrypt_aead(
    provider: &dyn KeyProvider,
    ciphertext_with_nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    if ciphertext_with_nonce.len() < 12 + 16 {
        return Err(VaultError::Encryption("ciphertext too short".into()));
    }
    let key = provider.obtain_key()?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.as_bytes()));
    let (nonce_bytes, ciphertext) = ciphertext_with_nonce.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::Encryption("AEAD authentication failed".into()))
}

/// Whether content must be encrypted under the active config.
#[must_use]
pub fn encryption_required(config: &EncryptionConfig) -> bool {
    config.encryption_enabled
        && matches!(
            config.encryption_mode,
            EncryptionMode::Required | EncryptionMode::Optional
        )
        && config.encryption_mode == EncryptionMode::Required
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_detection() {
        let key = KeyMaterial::random();
        let provider = MemoryKeyProvider::new("test-key-ref", key, 1);
        let (ct, meta) = encrypt_aead(&provider, b"evidence-bytes", b"aad-v1").unwrap();
        assert!(meta.encryption_enabled);
        assert!(!ct.starts_with(b"evidence-bytes"));
        let pt = decrypt_aead(&provider, &ct, b"aad-v1").unwrap();
        assert_eq!(pt, b"evidence-bytes");
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(decrypt_aead(&provider, &tampered, b"aad-v1").is_err());
        assert!(decrypt_aead(&provider, &ct, b"wrong-aad").is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let provider_a = MemoryKeyProvider::new("a", KeyMaterial::random(), 1);
        let provider_b = MemoryKeyProvider::new("b", KeyMaterial::random(), 1);
        let (ct, _) = encrypt_aead(&provider_a, b"secret-content", b"aad").unwrap();
        assert!(decrypt_aead(&provider_b, &ct, b"aad").is_err());
    }

    #[test]
    fn production_rejects_fixture_mode() {
        let mut cfg = EncryptionConfig::synthetic_fixture_plaintext();
        cfg.production = true;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn prevents_downgrade() {
        let prev = EncryptionConfig::production_required("k", "memory");
        let next = EncryptionConfig::synthetic_fixture_plaintext();
        assert!(prev.prevent_downgrade(&next).is_ok()); // calling on prev vs next wrong way
        assert!(next.prevent_downgrade(&prev).is_err());
    }

    #[test]
    fn unavailable_provider_fails_closed() {
        let provider = UnavailableKeyProvider::new("missing");
        assert!(encrypt_aead(&provider, b"x", b"aad").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_must_be_private_and_well_formed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.key");
        let write = |bytes: &[u8], mode| {
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            MemoryKeyProvider::from_key_file(&path)
        };
        let raw = write(&[7; 32], 0o600).unwrap();
        let text = write(format!("{}\n", "07".repeat(32)).as_bytes(), 0o600).unwrap();
        let other = write(&[8; 32], 0o600).unwrap();
        assert_eq!(raw.key_reference(), text.key_reference());
        assert_ne!(raw.key_reference(), other.key_reference());
        assert!(write(&[7; 32], 0o644).is_err());
        assert!(write(b"short", 0o600).is_err());
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = KeyMaterial::random();
        let text = format!("{key:?}");
        assert!(text.contains("REDACTED"));
        assert!(!text.contains(&hex::encode(key.as_bytes())));
    }
}
