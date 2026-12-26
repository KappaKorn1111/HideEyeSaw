//! Optional hand-off of accepted intake content into the HideEyeSaw evidence vault.

use crate::error::IntakeError;
use crate::types::IntakeRequest;
use hideeyesaw_domain::{ArtifactKind, ArtifactSourceType, AuditLog, Sha256Hex};
use hideeyesaw_vault::{
    encryption::encryption_required, ActorType, EncryptionConfig, IngestRequest, KeyProvider,
    TimestampQuality, Vault,
};
use std::sync::Arc;

/// Options for vault hand-off: an injected [`KeyProvider`] and an existing encrypted
/// vault, or explicit non-production fixture mode.
#[derive(Clone)]
pub struct VaultHandOff {
    /// Vault root directory.
    pub vault_root: std::path::PathBuf,
    /// Key provider used to open/initialize the vault. Required for production.
    pub key_provider: Arc<dyn KeyProvider>,
    /// When true, allow initializing a synthetic plaintext fixture vault.
    /// Must never be set for production intake.
    pub allow_plaintext_synthetic_fixtures: bool,
}

/// Store accepted bytes in the configured vault, returning the vault artifact id.
///
/// # Errors
/// Fails when the vault is missing, is plaintext without the fixture flag, was
/// created for another key reference, or cannot store the content.
pub fn store_accepted_in_vault(
    handoff: &VaultHandOff,
    request: &IntakeRequest,
    bytes: &[u8],
    sha256: &str,
    media_type: &str,
    max_bytes: u64,
) -> Result<String, IntakeError> {
    let sha = Sha256Hex::parse(sha256).map_err(|err| IntakeError::Vault(err.to_string()))?;
    let mut vault = open_vault(handoff, max_bytes)?;

    let ingest = IngestRequest {
        filename: request.declared_filename.clone(),
        media_type: media_type.to_string(),
        artifact_type: artifact_kind_for(media_type),
        size_bytes: bytes.len() as u64,
        sha256: sha,
        source_type: ArtifactSourceType::LocalImport,
        source_reference: request.source_reference.clone(),
        acquired_at: request.acquired_at,
        acquired_at_quality: if request.acquired_at.is_some() {
            TimestampQuality::Exact
        } else {
            TimestampQuality::Unknown
        },
        collection_method: request.collection_method.clone(),
        collected_by: request.authorization.actor_id.clone(),
        authorization_scope: request.authorization.case_id.clone(),
        acquisition_tool: "hideeyesaw-intake".into(),
        acquisition_tool_version: crate::types::PARSER_VERSION.to_string(),
        acquisition_host_reference: "local".into(),
        actor_id: request.authorization.actor_id.clone(),
        actor_type: ActorType::Service,
        notes: request.notes.clone(),
        labels: Default::default(),
    };
    let result = vault
        .ingest_artifact(&ingest, bytes)
        .map_err(|err| IntakeError::Vault(err.to_string()))?;
    Ok(result.artifact.id.to_string())
}

fn open_vault(handoff: &VaultHandOff, max_bytes: u64) -> Result<Vault, IntakeError> {
    let root = &handoff.vault_root;
    let keys = Arc::clone(&handoff.key_provider);
    if !root.join("metadata").join("vault.db").is_file() {
        if !handoff.allow_plaintext_synthetic_fixtures {
            return Err(IntakeError::Vault(
                "vault is not initialized; intake never creates one outside synthetic fixture mode"
                    .into(),
            ));
        }
        return Vault::initialize_vault(
            root,
            EncryptionConfig::synthetic_fixture_plaintext(),
            keys,
            AuditLog::new(),
            max_bytes,
        )
        .map_err(|err| IntakeError::Vault(err.to_string()));
    }
    let vault = Vault::open(root, keys, AuditLog::new(), max_bytes)
        .map_err(|err| IntakeError::Vault(err.to_string()))?;
    let encryption = vault.encryption_config();
    if encryption_required(encryption) {
        // Content written under a different key could not be read back later.
        if encryption.key_reference != handoff.key_provider.key_reference() {
            return Err(IntakeError::Vault(
                "key provider reference does not match the vault's key reference".into(),
            ));
        }
    } else if !handoff.allow_plaintext_synthetic_fixtures {
        return Err(IntakeError::Vault(
            "vault is not encrypted; refused outside synthetic fixture mode".into(),
        ));
    }
    Ok(vault)
}

fn artifact_kind_for(media_type: &str) -> ArtifactKind {
    let m = media_type.to_ascii_lowercase();
    if m.contains("evtx") || m.contains("json") || m.contains("xml") || m.contains("csv") {
        ArtifactKind::EventLog
    } else if m.contains("zip") {
        ArtifactKind::Archive
    } else {
        ArtifactKind::Unknown
    }
}
