//! Typed intake commands with machine-readable JSON output.

use crate::error::IntakeError;
use crate::limits::IntakeLimits;
use crate::pipeline::{intake_with_recovery, IntakeConfig};
use crate::quarantine::QuarantineStore;
use crate::types::IntakeRequest;
use hideeyesaw_domain::AuditLog;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;

/// Structured command result (no secrets / raw evidence dumps).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResult {
    /// Command name.
    pub command: String,
    /// Success flag.
    pub ok: bool,
    /// Result payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// Intake command enumeration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum IntakeCommand {
    /// Run intake for a request under a workspace root.
    IntakeArtifact {
        /// Workspace containing quarantine/ and temporary/.
        workspace: PathBuf,
        /// Intake request.
        request: Box<IntakeRequest>,
        /// Optional tight test limits.
        #[serde(default)]
        use_test_limits: bool,
        /// Optional vault root for accepted storage.
        #[serde(default)]
        vault_root: Option<PathBuf>,
        /// Explicit non-production flag allowing synthetic plaintext vault fixtures.
        /// Never enable for production intake.
        #[serde(default)]
        allow_plaintext_synthetic_fixtures: bool,
    },
    /// List pending quarantine ids.
    ListQuarantine {
        /// Quarantine root.
        quarantine_root: PathBuf,
    },
    /// Release from quarantine (authorized).
    ReleaseQuarantine {
        /// Quarantine root.
        quarantine_root: PathBuf,
        /// Quarantine id.
        quarantine_id: String,
        /// Actor.
        actor_id: String,
        /// Justification.
        justification: String,
    },
    /// Reject quarantined content.
    RejectQuarantine {
        /// Quarantine root.
        quarantine_root: PathBuf,
        /// Quarantine id.
        quarantine_id: String,
        /// Actor.
        actor_id: String,
        /// Justification.
        justification: String,
    },
    /// Show production default limits.
    ShowLimits,
}

/// Run a typed intake command.
#[must_use]
pub fn run_command(command: IntakeCommand) -> CommandResult {
    let name = command_name(&command);
    match dispatch(command) {
        Ok(value) => CommandResult {
            command: name.into(),
            ok: true,
            result: Some(value),
            error: None,
        },
        Err(err) => CommandResult {
            command: name.into(),
            ok: false,
            result: None,
            error: Some(json!({
                "message": err.to_string(),
                "quarantine_reason": err.quarantine_reason().map(|r| r.as_str()),
            })),
        },
    }
}

fn command_name(command: &IntakeCommand) -> &'static str {
    match command {
        IntakeCommand::IntakeArtifact { .. } => "intake_artifact",
        IntakeCommand::ListQuarantine { .. } => "list_quarantine",
        IntakeCommand::ReleaseQuarantine { .. } => "release_quarantine",
        IntakeCommand::RejectQuarantine { .. } => "reject_quarantine",
        IntakeCommand::ShowLimits => "show_limits",
    }
}

fn dispatch(command: IntakeCommand) -> Result<Value, IntakeError> {
    match command {
        IntakeCommand::ShowLimits => serde_json::to_value(IntakeLimits::production())
            .map_err(|err| IntakeError::Persistence(err.to_string())),
        IntakeCommand::ListQuarantine { quarantine_root } => {
            let store = QuarantineStore::open(quarantine_root)?;
            let ids = store.list_pending()?;
            Ok(json!({ "pending": ids }))
        }
        IntakeCommand::ReleaseQuarantine {
            quarantine_root,
            quarantine_id,
            actor_id,
            justification,
        } => {
            let store = QuarantineStore::open(quarantine_root)?;
            let rec = store.release(&quarantine_id, &actor_id, &justification)?;
            serde_json::to_value(rec).map_err(|err| IntakeError::Persistence(err.to_string()))
        }
        IntakeCommand::RejectQuarantine {
            quarantine_root,
            quarantine_id,
            actor_id,
            justification,
        } => {
            let store = QuarantineStore::open(quarantine_root)?;
            let rec = store.reject(&quarantine_id, &actor_id, &justification)?;
            serde_json::to_value(rec).map_err(|err| IntakeError::Persistence(err.to_string()))
        }
        IntakeCommand::IntakeArtifact {
            workspace,
            request,
            use_test_limits,
            vault_root,
            allow_plaintext_synthetic_fixtures,
        } => {
            let mut config = IntakeConfig::under_workspace(workspace)?;
            if use_test_limits {
                config.limits = IntakeLimits::test_tight();
            }
            if let Some(root) = vault_root {
                if !allow_plaintext_synthetic_fixtures {
                    return Err(IntakeError::Vault(
                        "CLI vault hand-off requires allow_plaintext_synthetic_fixtures for synthetic fixtures, or use the library API with an injected KeyProvider against a pre-initialized encrypted vault"
                            .into(),
                    ));
                }
                // Deterministic fixture key — never randomly generated per call.
                let key = hideeyesaw_vault::KeyMaterial::from_bytes(&[0x42_u8; 32])
                    .map_err(|err| IntakeError::Vault(err.to_string()))?;
                let provider = std::sync::Arc::new(hideeyesaw_vault::MemoryKeyProvider::new(
                    "intake-cli-fixture-key",
                    key,
                    1,
                ));
                config = config.with_vault_handoff(root, provider, true);
            }
            let audit = AuditLog::new();
            let bundle = intake_with_recovery(&request, &config, &audit)?;
            Ok(json!({
                "result": bundle.result,
                "manifest": bundle.manifest,
                "lifecycle_state": bundle.lifecycle.state,
                "lifecycle_history": bundle.lifecycle.history,
                "record_count": bundle.records.len(),
                "audit_events": audit.events().len(),
            }))
        }
    }
}
