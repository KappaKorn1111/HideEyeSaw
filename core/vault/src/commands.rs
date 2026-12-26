//! Typed vault commands with machine-readable JSON output.

use crate::encryption::EncryptionConfig;
use crate::error::VaultError;
use crate::types::{ChainEventType, CommandResult};
use crate::vault::{command_result, IngestRequest, Vault};
use hideeyesaw_domain::{EntityId, Sha256Hex};
use hideeyesaw_policy::Caller;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;

/// Vault command enumeration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum VaultCommand {
    /// Initialize vault.
    InitializeVault {
        /// Root path.
        root: PathBuf,
        /// First administrators; at least two different people.
        administrators: Vec<String>,
    },
    /// Configure encryption.
    ConfigureEncryption {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Replacement config (no secrets).
        config: EncryptionConfig,
    },
    /// Ingest artifact from inline base64 content (tests/CLI small fixtures only).
    IngestArtifact {
        /// Request metadata.
        request: IngestRequest,
        /// Content as UTF-8 text for synthetic fixtures (not for malware samples).
        content_utf8: String,
    },
    /// Verify artifact.
    VerifyArtifact {
        /// Artifact id.
        artifact_id: EntityId,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Inspect artifact metadata.
    InspectArtifact {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Artifact id.
        artifact_id: EntityId,
    },
    /// List artifacts.
    ListArtifacts {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// List duplicates.
    ListDuplicates {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Retrieve artifact (returns size + digest only in JSON; content omitted from logs).
    RetrieveArtifact {
        /// Artifact id.
        artifact_id: EntityId,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Export artifact.
    ExportArtifact {
        /// Artifact id.
        artifact_id: EntityId,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Justification.
        justification: String,
        /// Relative destination under exports/.
        dest_relative: String,
    },
    /// Validate chain.
    ValidateChain {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Artifact id.
        artifact_id: EntityId,
    },
    /// Archive artifact.
    ArchiveArtifact {
        /// Artifact id.
        artifact_id: EntityId,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Validate vault.
    ValidateVault {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Repair incomplete ingest.
    RepairIncompleteIngest {
        /// Incomplete ingest id.
        incomplete_id: EntityId,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Action: discard | report.
        action: String,
    },
    /// Inspect vault.
    InspectVault {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Create chain event.
    CreateChainEvent {
        /// Event type string.
        event_type: String,
        /// Artifact id.
        artifact_id: Option<EntityId>,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Reason.
        reason: String,
    },
}

/// Run a typed command against an open vault (except initialize).
///
/// # Errors
/// Returns structured vault errors via [`CommandResult`].
pub fn run_command(vault: &mut Vault, command: VaultCommand) -> CommandResult {
    let name = command_name(&command);
    let result = dispatch(vault, command);
    command_result(name, result)
}

fn command_name(command: &VaultCommand) -> &'static str {
    match command {
        VaultCommand::InitializeVault { .. } => "initialize_vault",
        VaultCommand::ConfigureEncryption { .. } => "configure_encryption",
        VaultCommand::IngestArtifact { .. } => "ingest_artifact",
        VaultCommand::VerifyArtifact { .. } => "verify_artifact",
        VaultCommand::InspectArtifact { .. } => "inspect_artifact",
        VaultCommand::ListArtifacts { .. } => "list_artifacts",
        VaultCommand::ListDuplicates { .. } => "list_duplicates",
        VaultCommand::RetrieveArtifact { .. } => "retrieve_artifact",
        VaultCommand::ExportArtifact { .. } => "export_artifact",
        VaultCommand::ValidateChain { .. } => "validate_chain",
        VaultCommand::ArchiveArtifact { .. } => "archive_artifact",
        VaultCommand::ValidateVault { .. } => "validate_vault",
        VaultCommand::RepairIncompleteIngest { .. } => "repair_incomplete_ingest",
        VaultCommand::InspectVault { .. } => "inspect_vault",
        VaultCommand::CreateChainEvent { .. } => "create_chain_event",
    }
}

fn dispatch(vault: &mut Vault, command: VaultCommand) -> Result<serde_json::Value, VaultError> {
    match command {
        VaultCommand::InitializeVault { .. } => Err(VaultError::Validation(
            "initialize_vault must be called via Vault::initialize_vault".into(),
        )),
        VaultCommand::ConfigureEncryption { caller, config } => {
            vault.configure_encryption(config, caller)?;
            Ok(json!({"status":"configured"}))
        }
        VaultCommand::IngestArtifact {
            request,
            content_utf8,
        } => {
            let result = vault.ingest_artifact(&request, content_utf8.as_bytes())?;
            Ok(serde_json::to_value(result)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::VerifyArtifact {
            artifact_id,
            caller,
        } => {
            let result = vault.verify_artifact(artifact_id, caller)?;
            Ok(serde_json::to_value(result)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::InspectArtifact {
            caller,
            artifact_id,
        } => {
            let artifact = vault.retrieve_metadata(artifact_id, caller)?;
            Ok(serde_json::to_value(artifact)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::ListArtifacts { caller } => {
            let list = vault.list_artifacts(caller)?;
            Ok(serde_json::to_value(list)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::ListDuplicates { caller } => {
            let list = vault.list_duplicates(caller)?;
            Ok(serde_json::to_value(list)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::RetrieveArtifact {
            artifact_id,
            caller,
        } => {
            let bytes = vault.retrieve_artifact(artifact_id, caller)?;
            Ok(json!({
                "artifact_id": artifact_id.to_string(),
                "size_bytes": bytes.len(),
                "sha256": Sha256Hex::hash_bytes(&bytes).as_str(),
                "content_omitted": true,
            }))
        }
        VaultCommand::ExportArtifact {
            artifact_id,
            caller,
            justification,
            dest_relative,
        } => {
            let path =
                vault.export_evidence(artifact_id, caller, &justification, &dest_relative)?;
            Ok(json!({"export_path": path.display().to_string()}))
        }
        VaultCommand::ValidateChain {
            caller,
            artifact_id,
        } => {
            let report = vault.validate_chain(artifact_id, caller)?;
            Ok(serde_json::to_value(report)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::ArchiveArtifact {
            artifact_id,
            caller,
        } => {
            let artifact = vault.archive_artifact(artifact_id, caller)?;
            Ok(serde_json::to_value(artifact)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::ValidateVault { caller } => vault.validate_vault(caller),
        VaultCommand::RepairIncompleteIngest {
            incomplete_id,
            caller,
            action,
        } => vault.repair_incomplete_ingest(incomplete_id, caller, &action),
        VaultCommand::InspectVault { caller } => {
            let inspection = vault.inspect_vault(caller)?;
            Ok(serde_json::to_value(inspection)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
        VaultCommand::CreateChainEvent {
            event_type,
            artifact_id,
            caller,
            reason,
        } => {
            let event_type = parse_event_type(&event_type)?;
            let event = vault.create_chain_event(
                caller,
                event_type,
                artifact_id,
                None,
                &reason,
                None,
                None,
            )?;
            Ok(serde_json::to_value(event)
                .map_err(|err| VaultError::Serialization(err.to_string()))?)
        }
    }
}

fn parse_event_type(value: &str) -> Result<ChainEventType, VaultError> {
    match value {
        "created" => Ok(ChainEventType::Created),
        "received" => Ok(ChainEventType::Received),
        "imported" => Ok(ChainEventType::Imported),
        "hashed" => Ok(ChainEventType::Hashed),
        "validated" => Ok(ChainEventType::Validated),
        "stored" => Ok(ChainEventType::Stored),
        "verified" => Ok(ChainEventType::Verified),
        "duplicate_detected" => Ok(ChainEventType::DuplicateDetected),
        "accessed" => Ok(ChainEventType::Accessed),
        "exported" => Ok(ChainEventType::Exported),
        "annotated" => Ok(ChainEventType::Annotated),
        "sealed" => Ok(ChainEventType::Sealed),
        "quarantined" => Ok(ChainEventType::Quarantined),
        "released" => Ok(ChainEventType::Released),
        "archived" => Ok(ChainEventType::Archived),
        "integrity_check_passed" => Ok(ChainEventType::IntegrityCheckPassed),
        "integrity_check_failed" => Ok(ChainEventType::IntegrityCheckFailed),
        "retrieval_failed" => Ok(ChainEventType::RetrievalFailed),
        "mutation_rejected" => Ok(ChainEventType::MutationRejected),
        "deletion_rejected" => Ok(ChainEventType::DeletionRejected),
        "retention_action" => Ok(ChainEventType::RetentionAction),
        other => Err(VaultError::Validation(format!(
            "unknown chain event type: {other}"
        ))),
    }
}
