//! Typed policy engine commands with machine-readable JSON output.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::action::Action;
use crate::admin::{compare_policy_versions, stored_version, validate_policy, PolicyDraft};
use crate::decision_log::{DecisionQuery, EnforcementPoint};
use crate::error::AuthError;
use crate::request::AuthorizationRequest;
use crate::services::{AuthorizationServices, Caller};
use crate::subject::SubjectType;

/// Command result envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResult {
    /// Whether the command succeeded.
    pub ok: bool,
    /// Command name.
    pub command: String,
    /// Result payload.
    pub result: Value,
    /// Structured error when not ok.
    pub error: Option<Value>,
}

/// Policy engine commands. Each one names its caller and is authorized, except
/// `bootstrap` (first use only) and the stateless `validate_policy` and
/// `list_actions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum PolicyCommand {
    /// Create the first administrators and baseline policies.
    Bootstrap {
        /// At least two human administrators.
        administrators: Vec<String>,
    },
    /// Register a subject with no access.
    RegisterSubject {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// New subject id.
        subject_id: String,
        /// Subject type.
        subject_type: SubjectType,
    },
    /// Grant roles and case memberships.
    GrantScope {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Subject to change.
        subject_id: String,
        /// Roles.
        #[serde(default)]
        roles: Vec<String>,
        /// Cases.
        #[serde(default)]
        cases: Vec<String>,
    },
    /// Remove roles and case memberships.
    RevokeScope {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Subject to change.
        subject_id: String,
        /// Roles.
        #[serde(default)]
        roles: Vec<String>,
        /// Cases.
        #[serde(default)]
        cases: Vec<String>,
    },
    /// Disable a subject.
    DisableSubject {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Subject to disable.
        subject_id: String,
    },
    /// Decide and log an authorization request for a calling service.
    EvaluatePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Action string.
        action: String,
        /// Resource attributes from the service that owns the resource.
        resource: Value,
        /// Purpose.
        purpose: String,
        /// Enforcement point.
        #[serde(default = "default_enforcement")]
        enforcement_point: EnforcementPoint,
    },
    /// Evaluate a hypothetical request without side effects.
    SimulatePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Hypothetical request.
        request: Box<AuthorizationRequest>,
    },
    /// Create a draft policy.
    CreatePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy content.
        policy: Box<PolicyDraft>,
    },
    /// Replace a draft's content.
    RevisePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
        /// Policy content.
        policy: Box<PolicyDraft>,
    },
    /// Check policy content without storing it.
    ValidatePolicy {
        /// Policy content.
        policy: Box<PolicyDraft>,
    },
    /// Review a draft.
    ReviewPolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
    },
    /// Activate a policy.
    ActivatePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
    },
    /// Suspend a policy.
    SuspendPolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
    },
    /// Revoke a policy.
    RevokePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
    },
    /// Archive a policy.
    ArchivePolicy {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
    },
    /// List every stored revision of a policy.
    PolicyHistory {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
    },
    /// Compare two stored versions.
    ComparePolicyVersions {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
        /// Left version.
        left: String,
        /// Right version.
        right: String,
    },
    /// Restore a stored version.
    RollbackPolicyVersion {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Policy id.
        policy_id: String,
        /// Version to restore.
        version: String,
    },
    /// Show an approval request.
    ShowApproval {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Approval to show.
        decide_id: String,
    },
    /// Approve an approval request.
    Approve {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Approval to decide.
        decide_id: String,
        /// Reason.
        reason: String,
    },
    /// Reject an approval request.
    RejectApproval {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Approval to decide.
        decide_id: String,
        /// Reason.
        reason: String,
    },
    /// Cancel one's own approval request.
    CancelApproval {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Approval to cancel.
        decide_id: String,
    },
    /// Verify the decision log's hash chain.
    ValidateDecisionLog {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Query decisions.
    QueryDecisions {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Subject filter.
        #[serde(default)]
        subject_id: Option<String>,
        /// Action filter.
        #[serde(default)]
        action: Option<String>,
        /// Resource filter.
        #[serde(default)]
        resource_id: Option<String>,
        /// Limit.
        #[serde(default = "default_limit")]
        limit: usize,
    },
    /// Export the decision log.
    ExportDecisionLog {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
    },
    /// Archive a decision-log snapshot.
    ArchiveDecisionLog {
        /// Caller.
        #[serde(flatten)]
        caller: Caller,
        /// Label.
        label: String,
    },
    /// List registered actions.
    ListActions,
}

const fn default_enforcement() -> EnforcementPoint {
    EnforcementPoint::Cli
}

const fn default_limit() -> usize {
    100
}

/// Run a policy command.
#[must_use]
pub fn run_command(services: &AuthorizationServices, command: PolicyCommand) -> CommandResult {
    let name = json!(command)["command"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    match dispatch(services, command) {
        Ok(result) => CommandResult {
            ok: true,
            command: name,
            result,
            error: None,
        },
        Err(err) => CommandResult {
            ok: false,
            command: name,
            result: Value::Null,
            error: Some(err.to_structured()),
        },
    }
}

fn dispatch(services: &AuthorizationServices, command: PolicyCommand) -> Result<Value, AuthError> {
    const AT: EnforcementPoint = EnforcementPoint::Cli;
    Ok(match command {
        PolicyCommand::Bootstrap { administrators } => {
            services.bootstrap(&administrators)?;
            json!({ "bootstrapped": true })
        }
        PolicyCommand::RegisterSubject {
            caller,
            subject_id,
            subject_type,
        } => json!(services.register_subject(&caller, &subject_id, subject_type, AT)?),
        PolicyCommand::GrantScope {
            caller,
            subject_id,
            roles,
            cases,
        } => json!(services.grant(&caller, &subject_id, &roles, &cases, AT)?),
        PolicyCommand::RevokeScope {
            caller,
            subject_id,
            roles,
            cases,
        } => json!(services.revoke(&caller, &subject_id, &roles, &cases, AT)?),
        PolicyCommand::DisableSubject { caller, subject_id } => {
            json!(services.disable_subject(&caller, &subject_id, AT)?)
        }
        PolicyCommand::EvaluatePolicy {
            caller,
            action,
            resource,
            purpose,
            enforcement_point,
        } => {
            json!(services.decide_untyped(&caller, &action, &resource, &purpose, enforcement_point))
        }
        PolicyCommand::SimulatePolicy { caller, request } => {
            json!(services.simulate(&caller, &request, AT)?)
        }
        PolicyCommand::CreatePolicy { caller, policy } => {
            json!(services.create_policy(&caller, *policy, AT)?)
        }
        PolicyCommand::RevisePolicy {
            caller,
            policy_id,
            policy,
        } => json!(services.revise_policy(&caller, &policy_id, *policy, AT)?),
        PolicyCommand::ValidatePolicy { policy } => {
            json!(validate_policy(&policy.into_policy("validation")))
        }
        PolicyCommand::ReviewPolicy { caller, policy_id } => {
            json!(services.review_policy(&caller, &policy_id, AT)?)
        }
        PolicyCommand::ActivatePolicy { caller, policy_id } => {
            json!(services.activate_policy(&caller, &policy_id, AT)?)
        }
        PolicyCommand::SuspendPolicy { caller, policy_id } => {
            json!(services.suspend_policy(&caller, &policy_id, AT)?)
        }
        PolicyCommand::RevokePolicy { caller, policy_id } => {
            json!(services.revoke_policy(&caller, &policy_id, AT)?)
        }
        PolicyCommand::ArchivePolicy { caller, policy_id } => {
            json!(services.archive_policy(&caller, &policy_id, AT)?)
        }
        PolicyCommand::PolicyHistory { caller, policy_id } => {
            json!(services.policy_history(&caller, &policy_id, AT)?)
        }
        PolicyCommand::ComparePolicyVersions {
            caller,
            policy_id,
            left,
            right,
        } => {
            services.policy_history(&caller, &policy_id, AT)?;
            let store = services.policies.as_ref();
            json!(compare_policy_versions(
                &stored_version(store, &policy_id, &left)?,
                &stored_version(store, &policy_id, &right)?,
            ))
        }
        PolicyCommand::RollbackPolicyVersion {
            caller,
            policy_id,
            version,
        } => json!(services.rollback_policy_version(&caller, &policy_id, &version, AT)?),
        PolicyCommand::ShowApproval { caller, decide_id } => {
            json!(services.show_approval(&caller, &decide_id, AT)?)
        }
        PolicyCommand::Approve {
            caller,
            decide_id,
            reason,
        } => json!(services.approve(&caller, &decide_id, &reason, AT)?),
        PolicyCommand::RejectApproval {
            caller,
            decide_id,
            reason,
        } => json!(services.reject(&caller, &decide_id, &reason, AT)?),
        PolicyCommand::CancelApproval { caller, decide_id } => {
            json!(services.cancel(&caller, &decide_id, AT)?)
        }
        PolicyCommand::ValidateDecisionLog { caller } => {
            json!(services.verify_decision_log(&caller, AT)?)
        }
        PolicyCommand::QueryDecisions {
            caller,
            subject_id,
            action,
            resource_id,
            limit,
        } => json!(services.query_decisions(
            &caller,
            &DecisionQuery {
                subject_id,
                action,
                resource_id,
                limit,
            },
            AT,
        )?),
        PolicyCommand::ExportDecisionLog { caller } => services.export_decision_log(&caller, AT)?,
        PolicyCommand::ArchiveDecisionLog { caller, label } => {
            json!({ "archived": services.archive_decision_log(&caller, &label, AT)? })
        }
        PolicyCommand::ListActions => {
            json!(Action::all().iter().map(|a| a.as_str()).collect::<Vec<_>>())
        }
    })
}
