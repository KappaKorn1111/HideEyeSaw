//! Optional hand-off of accepted intake content into the HideEyeSaw evidence vault.

use crate::error::{IntakeError, QuarantineReason};
use crate::types::IntakeRequest;
use hideeyesaw_domain::{ArtifactKind, ArtifactSourceType, AuditLog, Sha256Hex};
use hideeyesaw_vault::{
    ActorType, EncryptionConfig, IngestRequest, KeyProvider, TimestampQuality, Vault,
};
use std::sync::Arc;

/// Options for vault hand-off. Production paths require an injected [`KeyProvider`]
/// and a pre-initialized encrypted vault (or explicit non-production fixture mode).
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

/// Store accepted bytes into a configured vault.
///
/// Never generates a fresh random key per call. Never auto-creates a plaintext
/// production vault. Fail closed when the vault/key provider is missing or store fails.
///
/// # Errors
/// Returns vault-mapped intake errors.
pub fn store_accepted_in_vault(
    handoff: &VaultHandOff,
    request: &IntakeRequest,
    artifact_id: &str,
    bytes: &[u8],
    sha256: Option<&str>,
    size_bytes: u64,
    media_type: &str,
) -> Result<String, IntakeError> {
    let digest = sha256.ok_or_else(|| {
        IntakeError::reject(
            QuarantineReason::IntegrityFailure,
            "vault store requires sha256",
        )
    })?;
    let sha = Sha256Hex::parse(digest).map_err(|err| IntakeError::Vault(err.to_string()))?;

    let audit = AuditLog::new();
    let keys = Arc::clone(&handoff.key_provider);
    let vault_root = &handoff.vault_root;

    let db = vault_root.join("metadata").join("vault.db");
    let mut vault = if db.is_file() {
        Vault::open(vault_root, keys, audit, 64 * 1024 * 1024)
            .map_err(|err| IntakeError::Vault(err.to_string()))?
    } else if handoff.allow_plaintext_synthetic_fixtures {
        Vault::initialize_vault(
            vault_root,
            EncryptionConfig::synthetic_fixture_plaintext(),
            keys,
            audit,
            64 * 1024 * 1024,
        )
        .map_err(|err| IntakeError::Vault(err.to_string()))?
    } else {
        return Err(IntakeError::Vault(
            "vault is not initialized and plaintext synthetic fixture mode is not enabled; refuse hand-off"
                .into(),
        ));
    };

    let ingest = IngestRequest {
        filename: request.declared_filename.clone(),
        media_type: media_type.to_string(),
        artifact_type: artifact_kind_for(media_type),
        size_bytes,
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

    let id = result.artifact.id.to_string();
    let _ = artifact_id;
    Ok(format!("vault://artifact/{id}"))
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
