//! Typed intake commands with machine-readable JSON output.

use crate::error::IntakeError;
use crate::limits::IntakeLimits;
use crate::pipeline::{authorization_database, intake, IntakeConfig};
use crate::quarantine::{QuarantineStore, ReviewAuthorization};
use crate::types::IntakeRequest;
use hideeyesaw_domain::AuditLog;
use hideeyesaw_policy::{AuthorizationServices, Caller};
use hideeyesaw_vault::MemoryKeyProvider;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
        /// Workspace holding quarantine, manifests, custody chains, and temporary files.
        workspace: PathBuf,
        /// Intake request.
        request: Box<IntakeRequest>,
        /// Existing vault that receives accepted content.
        vault_root: PathBuf,
        /// Private file holding the vault key; required for encrypted vaults.
        #[serde(default)]
        vault_key_file: Option<PathBuf>,
        /// Limits to use instead of the production defaults; omitted fields keep them.
        #[serde(default)]
        limits: Box<IntakeLimits>,
        /// CSV delimiter, instead of detecting it.
        #[serde(default)]
        csv_delimiter: Option<char>,
        /// Include normalized records, which contain evidence content, in the output.
        #[serde(default)]
        include_records: bool,
    },
    /// Report every quarantined object, for operators and the console.
    ListQuarantine {
        /// Workspace holding the quarantine and its authorization database.
        workspace: PathBuf,
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Release from quarantine, with a second person's approval.
    ReleaseQuarantine {
        /// Workspace holding the quarantine and its authorization database.
        workspace: PathBuf,
        /// Quarantine id.
        quarantine_id: String,
        /// Reviewer, justification and approval.
        review: ReviewAuthorization,
    },
    /// Reject quarantined content.
    RejectQuarantine {
        /// Workspace holding the quarantine and its authorization database.
        workspace: PathBuf,
        /// Quarantine id.
        quarantine_id: String,
        /// Reviewer, justification and approval.
        review: ReviewAuthorization,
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
                "approval_id": match &err {
                    IntakeError::ApprovalRequired(id) => Some(id),
                    _ => None,
                },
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
        IntakeCommand::ShowLimits => to_value(&IntakeLimits::production()),
        IntakeCommand::ListQuarantine { workspace, caller } => {
            let (store, authorization) = open_workspace(&workspace)?;
            to_value(&store.report(&authorization, caller)?)
        }
        IntakeCommand::ReleaseQuarantine {
            workspace,
            quarantine_id,
            review,
        } => {
            let (store, authorization) = open_workspace(&workspace)?;
            to_value(&store.release(&authorization, &quarantine_id, &review)?)
        }
        IntakeCommand::RejectQuarantine {
            workspace,
            quarantine_id,
            review,
        } => {
            let (store, authorization) = open_workspace(&workspace)?;
            to_value(&store.reject(&authorization, &quarantine_id, &review)?)
        }
        IntakeCommand::IntakeArtifact {
            workspace,
            request,
            vault_root,
            vault_key_file,
            limits,
            csv_delimiter,
            include_records,
        } => {
            let mut config = IntakeConfig::under_workspace(workspace)?;
            config.limits = *limits;
            config.vault_root = Some(vault_root);
            config.csv_delimiter = csv_delimiter
                .map(|c| {
                    u8::try_from(c)
                        .map_err(|_| IntakeError::Malformed("csv_delimiter must be ASCII".into()))
                })
                .transpose()?;
            if let Some(path) = vault_key_file {
                let keys = MemoryKeyProvider::from_key_file(&path)
                    .map_err(|err| IntakeError::Vault(err.to_string()))?;
                config.vault_keys = Some(Arc::new(keys));
            }
            let bundle = intake(&request, &config, &AuditLog::new())?;
            let mut output = json!({
                "result": bundle.result,
                "manifest": bundle.manifest,
                "lifecycle_history": bundle.lifecycle.history,
                "record_count": bundle.records.len(),
            });
            if include_records {
                output["records"] = to_value(&bundle.records)?;
            }
            Ok(output)
        }
    }
}

/// Open a workspace that already exists, so a mistyped path is an error, not an empty report.
fn open_workspace(
    workspace: &Path,
) -> Result<(QuarantineStore, AuthorizationServices), IntakeError> {
    let root = workspace.join("quarantine");
    if !root.join("manifests").is_dir() {
        return Err(IntakeError::Persistence(
            "workspace has no existing quarantine".into(),
        ));
    }
    let authorization = AuthorizationServices::open(authorization_database(workspace))?;
    Ok((QuarantineStore::open(root)?, authorization))
}

fn to_value(value: &impl Serialize) -> Result<Value, IntakeError> {
    serde_json::to_value(value).map_err(|err| IntakeError::Persistence(err.to_string()))
}
