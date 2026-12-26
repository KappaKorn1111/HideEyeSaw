//! Optional hand-off of accepted intake content into the HideEyeSaw evidence vault.

use crate::error::IntakeError;
use crate::types::IntakeRequest;
use hideeyesaw_domain::{ArtifactKind, ArtifactSourceType, AuditLog, Sha256Hex};
use hideeyesaw_vault::{IngestRequest, KeyMaterial, MemoryKeyProvider, TimestampQuality, Vault};
use std::path::Path;
use std::sync::Arc;

/// Store accepted bytes into an existing vault, which authorizes the actor
/// against its own subjects and policies.
///
/// Only fixture-plaintext vaults are supported: intake holds no vault key, so
/// anything it encrypted could never be read back.
///
/// # Errors
/// Returns vault-mapped intake errors.
pub fn store_accepted_in_vault(
    vault_root: &Path,
    request: &IntakeRequest,
    artifact_id: &str,
    bytes: &[u8],
    sha256: Option<&str>,
    size_bytes: u64,
    media_type: &str,
) -> Result<String, IntakeError> {
    let digest = sha256.ok_or_else(|| {
        IntakeError::reject(
            crate::error::QuarantineReason::IntegrityFailure,
            "vault store requires sha256",
        )
    })?;
    let sha = Sha256Hex::parse(digest).map_err(|err| IntakeError::Vault(err.to_string()))?;

    let audit = AuditLog::new();
    let keys = Arc::new(MemoryKeyProvider::new(
        "intake-bridge-key-ref",
        KeyMaterial::random(),
        1,
    ));

    let mut vault = Vault::open(vault_root, keys, audit, 64 * 1024 * 1024)
        .map_err(|err| IntakeError::Vault(err.to_string()))?;
    if vault.encryption_config().encryption_enabled {
        return Err(IntakeError::Vault(
            "intake has no key for this encrypted vault; ingest through the vault instead".into(),
        ));
    }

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
        caller: request.authorization.actor_id.as_str().into(),
        notes: request.notes.clone(),
        labels: Default::default(),
    };

    let result = vault
        .ingest_artifact(&ingest, bytes)
        .map_err(|err| IntakeError::Vault(err.to_string()))?;

    // Prefer vault artifact id when ingest succeeds; fall back to intake id.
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
