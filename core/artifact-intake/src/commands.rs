//! Typed intake commands with machine-readable JSON output.

use crate::error::IntakeError;
use crate::limits::IntakeLimits;
use crate::pipeline::{intake_with_recovery, IntakeConfig};
use crate::quarantine::{list_quarantine, reject_quarantine, release_quarantine};
use crate::types::IntakeRequest;
use hideeyesaw_domain::AuditLog;
use hideeyesaw_policy::Caller;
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
        request: IntakeRequest,
        /// Optional tight test limits.
        #[serde(default)]
        use_test_limits: bool,
        /// Optional vault root for accepted storage.
        #[serde(default)]
        vault_root: Option<PathBuf>,
    },
    /// List pending quarantine ids.
    ListQuarantine {
        /// Workspace containing quarantine/ and authorization.db.
        workspace: PathBuf,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Release from quarantine (authorized).
    ReleaseQuarantine {
        /// Workspace containing quarantine/ and authorization.db.
        workspace: PathBuf,
        /// Quarantine id.
        quarantine_id: String,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Justification.
        justification: String,
    },
    /// Reject quarantined content.
    RejectQuarantine {
        /// Workspace containing quarantine/ and authorization.db.
        workspace: PathBuf,
        /// Quarantine id.
        quarantine_id: String,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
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
                "approval_id": match &err {
                    IntakeError::ApprovalRequired(id) => Some(id),
                    _ => None,
                },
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
        IntakeCommand::ListQuarantine { workspace, caller } => {
            let config = IntakeConfig::under_workspace(workspace)?;
            Ok(json!({ "pending": list_quarantine(&config, caller)? }))
        }
        IntakeCommand::ReleaseQuarantine {
            workspace,
            quarantine_id,
            caller,
            justification,
        } => {
            let config = IntakeConfig::under_workspace(workspace)?;
            let rec = release_quarantine(&config, caller, &quarantine_id, &justification)?;
            serde_json::to_value(rec).map_err(|err| IntakeError::Persistence(err.to_string()))
        }
        IntakeCommand::RejectQuarantine {
            workspace,
            quarantine_id,
            caller,
            justification,
        } => {
            let config = IntakeConfig::under_workspace(workspace)?;
            let rec = reject_quarantine(&config, caller, &quarantine_id, &justification)?;
            serde_json::to_value(rec).map_err(|err| IntakeError::Persistence(err.to_string()))
        }
        IntakeCommand::IntakeArtifact {
            workspace,
            request,
            use_test_limits,
            vault_root,
        } => {
            let mut config = IntakeConfig::under_workspace(workspace)?;
            if use_test_limits {
                config.limits = IntakeLimits::test_tight();
            }
            config.vault_root = vault_root;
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
