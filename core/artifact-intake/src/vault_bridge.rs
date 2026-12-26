//! Optional hand-off of accepted intake content into the HideEyeSaw evidence vault.

use crate::error::IntakeError;
use crate::types::IntakeRequest;
use hideeyesaw_domain::{ArtifactKind, ArtifactSourceType, AuditLog, Sha256Hex};
use hideeyesaw_vault::{
    ActorType, IngestRequest, KeyProvider, TimestampQuality, UnavailableKeyProvider, Vault,
};
use std::path::Path;
use std::sync::Arc;

/// Store accepted bytes in an existing vault and return the vault's artifact id.
///
/// Never creates a vault or a key. A missing vault, or an encrypted vault without a key
/// provider, is an error.
///
/// # Errors
/// Returns vault-mapped intake errors.
pub fn store_accepted_in_vault(
    vault_root: &Path,
    keys: Option<Arc<dyn KeyProvider>>,
    request: &IntakeRequest,
    bytes: &[u8],
    sha256: Option<&str>,
    size_bytes: u64,
    media_type: &str,
    max_bytes: u64,
) -> Result<String, IntakeError> {
    let digest = sha256.ok_or(IntakeError::MissingField("sha256"))?;
    let sha = Sha256Hex::parse(digest).map_err(|err| IntakeError::Vault(err.to_string()))?;
    let keys =
        keys.unwrap_or_else(|| Arc::new(UnavailableKeyProvider::new("intake-no-key-provider")));
    let mut vault = Vault::open(vault_root, keys, AuditLog::new(), max_bytes)
        .map_err(|err| IntakeError::Vault(err.to_string()))?;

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

    Ok(result.artifact.id.to_string())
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
