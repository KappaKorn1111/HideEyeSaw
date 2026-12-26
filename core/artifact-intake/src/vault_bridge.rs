//! Hand-off of validated intake content to the HideEyeSaw evidence vault.

use crate::error::{clip, IntakeError};
use crate::types::{DetectedFormat, IntakeRequest, PARSER_VERSION};
use hideeyesaw_domain::{ArtifactKind, ArtifactSourceType, AuditLog, Sha256Hex};
use hideeyesaw_vault::{
    IngestRequest, KeyProvider, TimestampQuality, UnavailableKeyProvider, Vault, VaultError,
};
use std::path::Path;
use std::sync::Arc;

/// Open an existing vault.
///
/// Never creates a vault or a key. A missing vault, or an encrypted vault without its own
/// key, is an error.
///
/// # Errors
/// Returns vault-mapped intake errors.
pub fn open_vault(
    vault_root: Option<&Path>,
    keys: Option<Arc<dyn KeyProvider>>,
    audit: &AuditLog,
    max_bytes: u64,
) -> Result<Vault, IntakeError> {
    let root = vault_root.ok_or_else(|| {
        IntakeError::Vault("no vault configured; content cannot be accepted".into())
    })?;
    let keys =
        keys.unwrap_or_else(|| Arc::new(UnavailableKeyProvider::new("intake-no-key-provider")));
    let vault = Vault::open(root, keys.clone(), audit.clone(), max_bytes)
        .map_err(|err| IntakeError::Vault(err.to_string()))?;
    // Content sealed with another key could not be read back with the vault's own.
    let encryption = vault.encryption();
    if encryption.encryption_enabled && keys.key_reference() != encryption.key_reference {
        return Err(IntakeError::Vault(
            "the supplied key does not belong to this vault".into(),
        ));
    }
    Ok(vault)
}

/// Validated content to store.
#[derive(Debug, Clone, Copy)]
pub struct AcceptedContent<'a> {
    /// File name recorded in the vault.
    pub filename: &'a str,
    /// Where the content came from.
    pub source_reference: &'a str,
    /// Exact original bytes.
    pub bytes: &'a [u8],
    /// SHA-256 calculated at intake; the vault recalculates and compares it.
    pub sha256: &'a str,
    /// Detected format.
    pub format: DetectedFormat,
}

/// Store content and return the vault's artifact id. The vault authorizes the actor against
/// its own subjects and policies.
///
/// # Errors
/// Returns vault-mapped intake errors.
pub fn store_in_vault(
    vault: &mut Vault,
    request: &IntakeRequest,
    content: AcceptedContent<'_>,
) -> Result<String, IntakeError> {
    let vault_error = |err: String| IntakeError::Vault(err);
    let ingest = IngestRequest {
        filename: content.filename.to_string(),
        media_type: content.format.media_type().to_string(),
        artifact_type: match content.format {
            DetectedFormat::Zip => ArtifactKind::Archive,
            DetectedFormat::Unknown | DetectedFormat::Directory => ArtifactKind::Unknown,
            _ => ArtifactKind::EventLog,
        },
        size_bytes: content.bytes.len() as u64,
        sha256: Sha256Hex::parse(content.sha256).map_err(|err| vault_error(err.to_string()))?,
        source_type: ArtifactSourceType::LocalImport,
        // The artifact schema allows 512 characters here; the intake manifest has the full path.
        source_reference: clip(content.source_reference),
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
        acquisition_tool_version: PARSER_VERSION.to_string(),
        acquisition_host_reference: "local".into(),
        caller: request.authorization.caller(),
        notes: request.notes.clone(),
        labels: Default::default(),
    };
    vault
        .ingest_artifact(&ingest, content.bytes)
        .map(|result| result.artifact.id.to_string())
        .map_err(|err| match err {
            VaultError::PolicyDenied(message) => {
                IntakeError::Unauthorized(format!("vault: {message}"))
            }
            VaultError::ApprovalRequired(id) => IntakeError::ApprovalRequired(id),
            other => vault_error(other.to_string()),
        })
}
