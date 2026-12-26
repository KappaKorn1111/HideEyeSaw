//! Typed policy engine commands with machine-readable JSON output.

use chrono::Utc;
use hideeyesaw_domain::{Policy, PolicyEffect, PolicyKind, PolicyLifecycle};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::admin::{
    activate_policy, archive_policy, compare_policy_versions, create_policy, review_policy,
    revoke_policy, rollback_policy_version, suspend_policy, validate_policy,
};
use crate::approval::ApprovalStore;
use crate::decision_log::{DecisionLog, DecisionQuery, EnforcementPoint};
use crate::error::AuthError;
use crate::evaluator::AuthorizationEvaluator;
use crate::request::AuthorizationRequest;
use crate::store::{InMemoryPolicyStore, PolicyStore};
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

impl CommandResult {
    fn ok(command: &str, result: Value) -> Self {
        Self {
            ok: true,
            command: command.into(),
            result,
            error: None,
        }
    }

    fn err(command: &str, err: AuthError) -> Self {
        Self {
            ok: false,
            command: command.into(),
            result: Value::Null,
            error: Some(err.to_structured()),
        }
    }
}

/// Policy engine commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum PolicyCommand {
    /// Evaluate an authorization request.
    Evaluate {
        /// Request.
        request: AuthorizationRequest,
        /// Enforcement point string.
        #[serde(default = "default_enforcement")]
        enforcement_point: String,
    },
    /// Simulate without logging.
    Simulate {
        /// Request.
        request: AuthorizationRequest,
    },
    /// Create draft policy.
    CreatePolicy {
        /// Policy kind string.
        policy_type: String,
        /// Subject selector.
        subject: String,
        /// Action selector.
        action: String,
        /// Resource selector.
        resource: String,
        /// Effect.
        effect: String,
        /// Conditions.
        #[serde(default)]
        conditions: Map<String, Value>,
        /// Priority.
        #[serde(default)]
        priority: u32,
        /// Created by.
        created_by: String,
        /// Actor type.
        #[serde(default = "default_human")]
        actor_type: String,
    },
    /// Validate a policy document.
    ValidatePolicy {
        /// Policy.
        policy: Policy,
    },
    /// Review draft.
    ReviewPolicy {
        /// Policy id.
        policy_id: String,
        /// Reviewer.
        reviewer: String,
    },
    /// Activate policy.
    ActivatePolicy {
        /// Policy id.
        policy_id: String,
        /// Actor id.
        actor_id: String,
        /// Actor type.
        #[serde(default = "default_human")]
        actor_type: String,
    },
    /// Suspend policy.
    SuspendPolicy {
        /// Policy id.
        policy_id: String,
        /// Actor id.
        actor_id: String,
        /// Actor type.
        #[serde(default = "default_human")]
        actor_type: String,
    },
    /// Revoke policy.
    RevokePolicy {
        /// Policy id.
        policy_id: String,
        /// Actor id.
        actor_id: String,
        /// Actor type.
        #[serde(default = "default_human")]
        actor_type: String,
    },
    /// Archive policy.
    ArchivePolicy {
        /// Policy id.
        policy_id: String,
        /// Actor id.
        actor_id: String,
    },
    /// Compare versions.
    ComparePolicyVersions {
        /// Left.
        left: Policy,
        /// Right.
        right: Policy,
    },
    /// Rollback.
    RollbackPolicyVersion {
        /// Policy id.
        policy_id: String,
        /// Prior snapshot.
        prior: Policy,
        /// Actor id.
        actor_id: String,
        /// Actor type.
        #[serde(default = "default_human")]
        actor_type: String,
    },
    /// Approve an approval request.
    Approve {
        /// Approval id.
        approval_id: String,
        /// Approver id.
        approver_id: String,
        /// Approver type.
        #[serde(default = "default_human")]
        approver_type: String,
        /// Reason.
        reason: String,
    },
    /// Reject an approval request.
    RejectApproval {
        /// Approval id.
        approval_id: String,
        /// Approver id.
        approver_id: String,
        /// Approver type.
        #[serde(default = "default_human")]
        approver_type: String,
        /// Reason.
        reason: String,
    },
    /// Validate decision log.
    ValidateDecisionLog,
    /// Detect tampering.
    DetectLogTampering,
    /// Query decisions.
    QueryDecisions {
        /// Subject filter.
        subject_id: Option<String>,
        /// Action filter.
        action: Option<String>,
        /// Resource filter.
        resource_id: Option<String>,
        /// Limit.
        #[serde(default = "default_limit")]
        limit: usize,
    },
    /// Export decision log.
    ExportDecisionLog,
    /// Archive decision log snapshot.
    ArchiveDecisionLog {
        /// Label.
        label: String,
    },
    /// List registered actions.
    ListActions,
    /// Put a full policy document into the store.
    PutPolicy {
        /// Policy.
        policy: Policy,
    },
}

fn default_enforcement() -> String {
    "cli".into()
}
fn default_human() -> String {
    "human_user".into()
}
fn default_limit() -> usize {
    100
}

/// Runtime context for command execution.
pub struct PolicyRuntime {
    /// Policy store.
    pub policies: InMemoryPolicyStore,
    /// Approvals.
    pub approvals: ApprovalStore,
    /// Decision log.
    pub decision_log: DecisionLog,
}

impl PolicyRuntime {
    /// Fresh in-memory runtime.
    #[must_use]
    pub fn new() -> Self {
        Self {
            policies: InMemoryPolicyStore::new(),
            approvals: ApprovalStore::new(),
            decision_log: DecisionLog::in_memory(),
        }
    }
}

impl Default for PolicyRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// Run a policy command.
#[must_use]
pub fn run_command(runtime: &PolicyRuntime, command: PolicyCommand) -> CommandResult {
    match command {
        PolicyCommand::Evaluate {
            request,
            enforcement_point,
        } => {
            let point = parse_enforcement(&enforcement_point);
            let evaluator = AuthorizationEvaluator::new(
                &runtime.policies,
                &runtime.approvals,
                &runtime.decision_log,
                point,
            );
            let decision = evaluator.evaluate(&request);
            CommandResult::ok("evaluate", json!(decision))
        }
        PolicyCommand::Simulate { request } => {
            let evaluator = AuthorizationEvaluator::new(
                &runtime.policies,
                &runtime.approvals,
                &runtime.decision_log,
                EnforcementPoint::PolicyEngine,
            );
            let decision = evaluator.simulate(&request);
            CommandResult::ok("simulate", json!(decision))
        }
        PolicyCommand::CreatePolicy {
            policy_type,
            subject,
            action,
            resource,
            effect,
            conditions,
            priority,
            created_by,
            actor_type,
        } => match (
            parse_policy_kind(&policy_type),
            parse_effect(&effect),
            parse_subject_type(&actor_type),
        ) {
            (Ok(kind), Ok(eff), Ok(st)) => {
                match create_policy(
                    &runtime.policies,
                    kind,
                    subject,
                    action,
                    resource,
                    eff,
                    conditions,
                    priority,
                    created_by,
                    st,
                ) {
                    Ok(p) => CommandResult::ok("create_policy", json!(p)),
                    Err(err) => CommandResult::err("create_policy", err),
                }
            }
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                CommandResult::err("create_policy", e)
            }
        },
        PolicyCommand::ValidatePolicy { policy } => {
            let report = validate_policy(&policy);
            CommandResult::ok("validate_policy", json!(report))
        }
        PolicyCommand::ReviewPolicy {
            policy_id,
            reviewer,
        } => match review_policy(&runtime.policies, &policy_id, &reviewer) {
            Ok(p) => CommandResult::ok("review_policy", json!(p)),
            Err(err) => CommandResult::err("review_policy", err),
        },
        PolicyCommand::ActivatePolicy {
            policy_id,
            actor_id,
            actor_type,
        } => match parse_subject_type(&actor_type)
            .and_then(|st| activate_policy(&runtime.policies, &policy_id, &actor_id, st))
        {
            Ok(p) => CommandResult::ok("activate_policy", json!(p)),
            Err(err) => CommandResult::err("activate_policy", err),
        },
        PolicyCommand::SuspendPolicy {
            policy_id,
            actor_id,
            actor_type,
        } => match parse_subject_type(&actor_type)
            .and_then(|st| suspend_policy(&runtime.policies, &policy_id, &actor_id, st))
        {
            Ok(p) => CommandResult::ok("suspend_policy", json!(p)),
            Err(err) => CommandResult::err("suspend_policy", err),
        },
        PolicyCommand::RevokePolicy {
            policy_id,
            actor_id,
            actor_type,
        } => match parse_subject_type(&actor_type)
            .and_then(|st| revoke_policy(&runtime.policies, &policy_id, &actor_id, st))
        {
            Ok(p) => CommandResult::ok("revoke_policy", json!(p)),
            Err(err) => CommandResult::err("revoke_policy", err),
        },
        PolicyCommand::ArchivePolicy {
            policy_id,
            actor_id,
        } => match archive_policy(&runtime.policies, &policy_id, &actor_id) {
            Ok(p) => CommandResult::ok("archive_policy", json!(p)),
            Err(err) => CommandResult::err("archive_policy", err),
        },
        PolicyCommand::ComparePolicyVersions { left, right } => {
            let diff = compare_policy_versions(&left, &right);
            CommandResult::ok("compare_policy_versions", json!(diff))
        }
        PolicyCommand::RollbackPolicyVersion {
            policy_id,
            prior,
            actor_id,
            actor_type,
        } => match parse_subject_type(&actor_type).and_then(|st| {
            rollback_policy_version(&runtime.policies, &policy_id, &prior, &actor_id, st)
        }) {
            Ok(p) => CommandResult::ok("rollback_policy_version", json!(p)),
            Err(err) => CommandResult::err("rollback_policy_version", err),
        },
        PolicyCommand::Approve {
            approval_id,
            approver_id,
            approver_type,
            reason,
        } => match parse_subject_type(&approver_type).and_then(|st| {
            runtime
                .approvals
                .approve(&approval_id, &approver_id, st, Utc::now(), reason)
        }) {
            Ok(r) => CommandResult::ok("approve", json!(r)),
            Err(err) => CommandResult::err("approve", err),
        },
        PolicyCommand::RejectApproval {
            approval_id,
            approver_id,
            approver_type,
            reason,
        } => match parse_subject_type(&approver_type).and_then(|st| {
            runtime
                .approvals
                .reject(&approval_id, &approver_id, st, Utc::now(), reason)
        }) {
            Ok(r) => CommandResult::ok("reject_approval", json!(r)),
            Err(err) => CommandResult::err("reject_approval", err),
        },
        PolicyCommand::ValidateDecisionLog => match runtime.decision_log.validate_decision_log() {
            Ok(v) => CommandResult::ok("validate_decision_log", json!({ "valid": v })),
            Err(err) => CommandResult::err("validate_decision_log", err),
        },
        PolicyCommand::DetectLogTampering => match runtime.decision_log.detect_log_tampering() {
            Ok(r) => CommandResult::ok("detect_log_tampering", json!(r)),
            Err(err) => CommandResult::err("detect_log_tampering", err),
        },
        PolicyCommand::QueryDecisions {
            subject_id,
            action,
            resource_id,
            limit,
        } => {
            let q = DecisionQuery {
                subject_id,
                action,
                resource_id,
                limit,
            };
            match runtime.decision_log.query_decisions(&q) {
                Ok(rows) => CommandResult::ok("query_decisions", json!(rows)),
                Err(err) => CommandResult::err("query_decisions", err),
            }
        }
        PolicyCommand::ExportDecisionLog => match runtime.decision_log.export_decision_log() {
            Ok(v) => CommandResult::ok("export_decision_log", v),
            Err(err) => CommandResult::err("export_decision_log", err),
        },
        PolicyCommand::ArchiveDecisionLog { label } => {
            match runtime.decision_log.archive_decision_log(label) {
                Ok(n) => CommandResult::ok("archive_decision_log", json!({ "archived": n })),
                Err(err) => CommandResult::err("archive_decision_log", err),
            }
        }
        PolicyCommand::ListActions => {
            let actions: Vec<&str> = crate::action::Action::all()
                .iter()
                .map(|a| a.as_str())
                .collect();
            CommandResult::ok("list_actions", json!(actions))
        }
        PolicyCommand::PutPolicy { policy } => {
            let outcome = import_draft(&runtime.policies, policy);
            match outcome {
                Ok(policy) => CommandResult::ok("put_policy", json!(policy)),
                Err(err) => CommandResult::err("put_policy", err),
            }
        }
    }
}

/// Import a policy document as a new draft. Existing policies are never replaced.
fn import_draft(store: &dyn PolicyStore, policy: Policy) -> Result<Policy, AuthError> {
    if policy.lifecycle_state != PolicyLifecycle::Draft {
        return Err(AuthError::Administration(
            "only draft policies can be imported".into(),
        ));
    }
    let report = validate_policy(&policy);
    if !report.syntax_ok || !report.semantic_ok {
        return Err(AuthError::Administration(format!(
            "invalid policy: {}",
            report.errors.join("; ")
        )));
    }
    if store
        .list_all()?
        .iter()
        .any(|existing| existing.id == policy.id)
    {
        return Err(AuthError::Administration("policy id already exists".into()));
    }
    store.put(policy.clone())?;
    Ok(policy)
}

fn parse_enforcement(raw: &str) -> EnforcementPoint {
    match raw {
        "console" => EnforcementPoint::Console,
        "api" => EnforcementPoint::Api,
        "cli" => EnforcementPoint::Cli,
        "background_job" => EnforcementPoint::BackgroundJob,
        "scheduled_job" => EnforcementPoint::ScheduledJob,
        "service" => EnforcementPoint::Service,
        "ai_agent" => EnforcementPoint::AiAgent,
        "database_service" => EnforcementPoint::DatabaseService,
        "update_workflow" => EnforcementPoint::UpdateWorkflow,
        "vault" => EnforcementPoint::Vault,
        "intake" => EnforcementPoint::Intake,
        _ => EnforcementPoint::Cli,
    }
}

fn parse_subject_type(raw: &str) -> Result<SubjectType, AuthError> {
    SubjectType::parse(raw)
        .ok_or_else(|| AuthError::InvalidRequest(format!("unknown subject type: {raw}")))
}

fn parse_policy_kind(raw: &str) -> Result<PolicyKind, AuthError> {
    serde_json::from_value(Value::String(raw.to_string()))
        .map_err(|_| AuthError::InvalidRequest(format!("unknown policy_type: {raw}")))
}

fn parse_effect(raw: &str) -> Result<PolicyEffect, AuthError> {
    match raw {
        "allow" => Ok(PolicyEffect::Allow),
        "deny" => Ok(PolicyEffect::Deny),
        "require_approval" => Ok(PolicyEffect::RequireApproval),
        other => Err(AuthError::InvalidRequest(format!(
            "unknown effect: {other}"
        ))),
    }
}
