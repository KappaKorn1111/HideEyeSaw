//! Authorization services: the one entry point HideEyeSaw services call before
//! they act.
//!
//! The caller supplies an actor id and, when resubmitting, an approval id.
//! Everything else about the actor comes from the subject directory.

use std::path::Path;

use chrono::{DateTime, Utc};
use hideeyesaw_domain::{sha256_canonical, EntityId, Policy, PolicyKind, PolicyLifecycle};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::action::{parse_action, Action};
use crate::admin::{self, PolicyDraft};
use crate::approval::{approval_error_reason, ApprovalRecord, ApprovalStore};
use crate::decision::{AuthorizationDecision, DecisionEffect, ReasonCode};
use crate::decision_log::{
    new_decision_id, DecisionLog, DecisionLogRecord, DecisionQuery, EnforcementPoint,
    LoggedRequest, TamperReport,
};
use crate::directory::{already_bootstrapped, edit_list, new_subject, SubjectDirectory};
use crate::error::AuthError;
use crate::evaluator::AuthorizationEvaluator;
use crate::request::{AuthorizationRequest, EnvironmentContext};
use crate::resource::{ResourceAttributes, ResourceType};
use crate::store::{InMemoryPolicyStore, PolicyStore, SqlitePolicyStore};
use crate::subject::{IdentityStatus, Subject, SubjectType};

/// Who is asking, and the approval they are presenting, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    /// Subject id, resolved in the subject directory.
    pub actor_id: String,
    /// Approval returned by an earlier attempt at the same operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

impl Caller {
    /// Caller resubmitting an operation with its approval.
    #[must_use]
    pub fn with_approval(actor_id: impl Into<String>, approval_id: impl Into<String>) -> Self {
        Self {
            actor_id: actor_id.into(),
            approval_id: Some(approval_id.into()),
        }
    }
}

impl From<&str> for Caller {
    fn from(actor_id: &str) -> Self {
        Self {
            actor_id: actor_id.into(),
            approval_id: None,
        }
    }
}

impl From<&Self> for Caller {
    fn from(caller: &Self) -> Self {
        caller.clone()
    }
}

/// Policies installed at bootstrap: role, resource type, and allowed actions.
/// High-impact actions still need an approval.
const BASELINE: &[(&str, ResourceType, &[Action])] = &[
    (
        "role:administrator",
        ResourceType::User,
        &[
            Action::UserCreate,
            Action::UserAssignScope,
            Action::UserRevokeScope,
            Action::UserDisable,
        ],
    ),
    (
        "role:administrator",
        ResourceType::Policy,
        &[
            Action::PolicyCreate,
            Action::PolicyRead,
            Action::PolicyReview,
            Action::PolicyActivate,
            Action::PolicySuspend,
            Action::PolicyRevoke,
            Action::PolicyArchive,
            Action::PolicySimulate,
            Action::PolicyRollback,
        ],
    ),
    (
        "role:administrator",
        ResourceType::DecisionLog,
        &[
            Action::DecisionLogRead,
            Action::DecisionLogExport,
            Action::DecisionLogArchive,
        ],
    ),
    (
        "role:administrator",
        ResourceType::Vault,
        &[
            Action::VaultInspect,
            Action::VaultConfigure,
            Action::VaultRepair,
        ],
    ),
    (
        "role:administrator",
        ResourceType::Approval,
        &[Action::ApprovalRead, Action::ApprovalDecide],
    ),
    (
        "role:analyst",
        ResourceType::Evidence,
        &[
            Action::EvidenceIngest,
            Action::EvidenceRead,
            Action::EvidenceInspect,
            Action::EvidenceAnnotate,
            Action::EvidenceVerify,
        ],
    ),
    (
        "role:custodian",
        ResourceType::Evidence,
        &[
            Action::EvidenceInspect,
            Action::EvidenceVerify,
            Action::EvidenceSeal,
            Action::EvidenceExport,
            Action::EvidenceArchive,
            Action::EvidenceRetain,
            Action::EvidenceRelease,
            Action::EvidenceReject,
        ],
    ),
    (
        "role:reviewer",
        ResourceType::Approval,
        &[Action::ApprovalRead, Action::ApprovalDecide],
    ),
    ("role:reviewer", ResourceType::Job, &[Action::JobApprove]),
    (
        "role:ingest_service",
        ResourceType::Evidence,
        &[Action::EvidenceIngest],
    ),
    ("*", ResourceType::Approval, &[Action::ApprovalCancel]),
];

/// Stores behind authorization, normally all in one SQLite database.
pub struct AuthorizationServices {
    pub(crate) policies: Box<dyn PolicyStore>,
    pub(crate) approvals: ApprovalStore,
    pub(crate) decision_log: DecisionLog,
    pub(crate) subjects: SubjectDirectory,
}

impl AuthorizationServices {
    /// Open or create the authorization database at `path`.
    ///
    /// # Errors
    /// Returns persistence errors, or an error when the decision log fails its
    /// integrity check.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let path = path.as_ref();
        Ok(Self {
            policies: Box::new(SqlitePolicyStore::open(path)?),
            approvals: ApprovalStore::open(path)?,
            decision_log: DecisionLog::open_sqlite(path)?,
            subjects: SubjectDirectory::open(path)?,
        })
    }

    /// Services that keep nothing on disk.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn in_memory() -> Result<Self, AuthError> {
        Ok(Self {
            policies: Box::new(InMemoryPolicyStore::new()),
            approvals: ApprovalStore::new(),
            decision_log: DecisionLog::in_memory(),
            subjects: SubjectDirectory::in_memory()?,
        })
    }

    /// Install the baseline policies and first administrators.
    ///
    /// This is the only unauthorized write, and it works only while no subject
    /// exists. Two people are required because administrators need each other's
    /// approval for high-impact changes.
    ///
    /// # Errors
    /// Returns when already bootstrapped or given fewer than two distinct ids.
    pub fn bootstrap(&self, administrators: &[String]) -> Result<(), AuthError> {
        let mut ids: Vec<&str> = administrators.iter().map(|id| id.trim()).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() < 2 || ids.iter().any(|id| id.is_empty()) {
            return Err(AuthError::Administration(
                "bootstrap needs two different human administrators".into(),
            ));
        }
        if !self.subjects.is_empty()? {
            return Err(already_bootstrapped());
        }
        for (subject, resource_type, actions) in BASELINE {
            for action in *actions {
                let policy = baseline_policy(subject, *resource_type, *action, ids[0]);
                self.policies.create(policy.clone())?;
                self.record_bootstrap(
                    Action::PolicyActivate,
                    ResourceType::Policy,
                    &policy.id.to_string(),
                )?;
            }
        }
        for id in &ids {
            self.record_bootstrap(Action::UserCreate, ResourceType::User, id)?;
        }
        let subjects: Vec<Subject> = ids
            .iter()
            .map(|id| new_subject(id, SubjectType::HumanUser, &["administrator"], &[]))
            .collect();
        self.subjects.create_first(&subjects)
    }

    fn record_bootstrap(
        &self,
        action: Action,
        resource_type: ResourceType,
        resource_id: &str,
    ) -> Result<(), AuthError> {
        let mut decision = AuthorizationDecision::denied(
            new_decision_id(),
            EntityId::new_v7().to_string(),
            ReasonCode::Allowed,
            "authorization database bootstrap",
            0,
        );
        decision.effect = DecisionEffect::Allow;
        decision.failure_code = None;
        self.decision_log
            .append(
                &decision,
                LoggedRequest {
                    correlation_id: &decision.request_id,
                    subject_id: "bootstrap",
                    subject_type: SubjectType::SystemProcess.as_str(),
                    action: action.as_str(),
                    resource_type: resource_type.as_str(),
                    resource_id,
                    requested_scope: &[],
                },
                EnforcementPoint::PolicyEngine,
            )
            .map(|_| ())
    }

    /// Decide and log whether a caller may act on a resource.
    ///
    /// `resource` must come from the calling service's own records. `scope`
    /// lists the parameters an approver is agreeing to, so that changing them
    /// invalidates the approval.
    #[must_use]
    pub fn decide(
        &self,
        caller: &Caller,
        action: Action,
        resource: ResourceAttributes,
        scope: &[String],
        purpose: &str,
        point: EnforcementPoint,
    ) -> AuthorizationDecision {
        let subject = match self.subjects.get(&caller.actor_id) {
            Ok(Some(subject)) => subject,
            Ok(None) => {
                let mut unknown =
                    new_subject(&caller.actor_id, SubjectType::SystemProcess, &[], &[]);
                unknown.identity_status = IdentityStatus::Unknown;
                unknown
            }
            Err(_) => {
                return self.refuse(
                    caller,
                    action.as_str(),
                    resource.resource_type.as_str(),
                    &resource.resource_id,
                    ReasonCode::EvaluationError,
                    point,
                );
            }
        };
        // An approval is bound to the request that asked for it.
        let prior = caller
            .approval_id
            .as_deref()
            .and_then(|id| self.approvals.get(id).ok());
        let (request_id, request_nonce) = prior.map_or_else(
            || {
                (
                    EntityId::new_v7().to_string(),
                    EntityId::new_v7().to_string(),
                )
            },
            |record| (record.request_id, record.request_nonce),
        );
        let request = AuthorizationRequest {
            request_id,
            subject,
            action,
            resource,
            environment: EnvironmentContext {
                approval_context: caller.approval_id.clone(),
                ..EnvironmentContext::default()
            },
            purpose: purpose.to_string(),
            requested_at: Utc::now(),
            request_nonce,
            client_reference: None,
            correlation_id: EntityId::new_v7().to_string(),
            requested_scope: scope.to_vec(),
            bypass_attempt: false,
        };
        self.evaluator(point).evaluate(&request)
    }

    /// Require permission to act, returning the resolved subject.
    ///
    /// # Errors
    /// Returns [`AuthError::ApprovalRequired`] when a human must approve first,
    /// and [`AuthError::Unauthorized`] for every other refusal.
    pub fn authorize(
        &self,
        caller: &Caller,
        action: Action,
        resource: ResourceAttributes,
        scope: &[String],
        purpose: &str,
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        let decision = self.decide(caller, action, resource, scope, purpose, point);
        require_allow(&decision)?;
        self.subject(&caller.actor_id)
    }

    /// Look up a registered subject.
    ///
    /// # Errors
    /// Returns when the subject is unknown.
    pub fn subject(&self, subject_id: &str) -> Result<Subject, AuthError> {
        self.subjects
            .get(subject_id)?
            .ok_or_else(|| AuthError::UnknownSubject(subject_id.to_string()))
    }

    /// Decide a request whose action and resource are still untrusted input.
    /// Unknown actions and malformed resources are denied and logged.
    #[must_use]
    pub fn decide_untyped(
        &self,
        caller: &Caller,
        action: &str,
        resource: &Value,
        purpose: &str,
        point: EnforcementPoint,
    ) -> AuthorizationDecision {
        let text = |key: &str| resource.get(key).and_then(Value::as_str).unwrap_or("");
        let resource_type =
            ResourceType::parse(text("resource_type")).map_or("unknown", ResourceType::as_str);
        let refuse = |reason| {
            self.refuse(
                caller,
                action,
                resource_type,
                text("resource_id"),
                reason,
                point,
            )
        };
        let Ok(parsed) = parse_action(action) else {
            return refuse(ReasonCode::UnknownAction);
        };
        match serde_json::from_value(resource.clone()) {
            Ok(resource) => self.decide(caller, parsed, resource, &[], purpose, point),
            Err(_) => refuse(ReasonCode::UnknownResource),
        }
    }

    /// Log a denial for a request that failed outside the evaluator.
    pub fn refuse(
        &self,
        caller: &Caller,
        action: &str,
        resource_type: &str,
        resource_id: &str,
        reason: ReasonCode,
        point: EnforcementPoint,
    ) -> AuthorizationDecision {
        let decision = AuthorizationDecision::denied(
            new_decision_id(),
            EntityId::new_v7().to_string(),
            reason,
            format!("denied: {}", reason.as_str()),
            0,
        );
        let subject_type = match self.subjects.get(&caller.actor_id) {
            Ok(Some(subject)) => subject.subject_type.as_str(),
            _ => "unknown",
        };
        let logged = self.decision_log.append(
            &decision,
            LoggedRequest {
                correlation_id: &decision.request_id,
                subject_id: &caller.actor_id,
                subject_type,
                action,
                resource_type,
                resource_id,
                requested_scope: &[],
            },
            point,
        );
        if logged.is_err() {
            return AuthorizationDecision::denied(
                decision.decision_id,
                decision.request_id,
                ReasonCode::EvaluationError,
                "decision could not be logged",
                0,
            );
        }
        decision
    }

    fn evaluator(&self, point: EnforcementPoint) -> AuthorizationEvaluator<'_> {
        AuthorizationEvaluator::new(
            self.policies.as_ref(),
            &self.approvals,
            &self.decision_log,
            point,
        )
    }

    // ----- approvals -----

    /// Read an approval request in order to decide it.
    ///
    /// # Errors
    /// Returns when not permitted or not found.
    pub fn show_approval(
        &self,
        caller: &Caller,
        approval_id: &str,
        point: EnforcementPoint,
    ) -> Result<ApprovalRecord, AuthError> {
        self.authorize_approval(caller, Action::ApprovalRead, approval_id, point)
            .map(|(record, _)| record)
    }

    /// Approve a request. The approver must be permitted to decide it, be
    /// human, and not be the requester.
    ///
    /// # Errors
    /// Returns when any of those fail; every failure is logged.
    pub fn approve(
        &self,
        caller: &Caller,
        approval_id: &str,
        reason: &str,
        point: EnforcementPoint,
    ) -> Result<ApprovalRecord, AuthError> {
        let (_, approver) =
            self.authorize_approval(caller, Action::ApprovalDecide, approval_id, point)?;
        self.approvals
            .approve(
                approval_id,
                &approver.subject_id,
                approver.subject_type,
                Utc::now(),
                reason,
            )
            .map_err(|err| self.approval_failure(caller, approval_id, err, point))
    }

    /// Reject a request, under the same rules as [`Self::approve`].
    ///
    /// # Errors
    /// Returns when not permitted; every failure is logged.
    pub fn reject(
        &self,
        caller: &Caller,
        approval_id: &str,
        reason: &str,
        point: EnforcementPoint,
    ) -> Result<ApprovalRecord, AuthError> {
        let (_, approver) =
            self.authorize_approval(caller, Action::ApprovalDecide, approval_id, point)?;
        self.approvals
            .reject(
                approval_id,
                &approver.subject_id,
                approver.subject_type,
                Utc::now(),
                reason,
            )
            .map_err(|err| self.approval_failure(caller, approval_id, err, point))
    }

    /// Cancel one's own approval request.
    ///
    /// # Errors
    /// Returns when the caller did not make the request or it is closed.
    pub fn cancel(
        &self,
        caller: &Caller,
        approval_id: &str,
        point: EnforcementPoint,
    ) -> Result<ApprovalRecord, AuthError> {
        let (_, requester) =
            self.authorize_approval(caller, Action::ApprovalCancel, approval_id, point)?;
        self.approvals
            .cancel(approval_id, &requester.subject_id, Utc::now())
            .map_err(|err| self.approval_failure(caller, approval_id, err, point))
    }

    fn authorize_approval(
        &self,
        caller: &Caller,
        action: Action,
        approval_id: &str,
        point: EnforcementPoint,
    ) -> Result<(ApprovalRecord, Subject), AuthError> {
        let record = self.approvals.get(approval_id).inspect_err(|_| {
            self.refuse(
                caller,
                action.as_str(),
                "approval",
                approval_id,
                ReasonCode::UnknownResource,
                point,
            );
        })?;
        let mut resource = ResourceAttributes::new(
            ResourceType::Approval,
            approval_id,
            record.approval_state.as_str(),
            record.updated_at,
        );
        resource.case_reference.clone_from(&record.case_reference);
        if action == Action::ApprovalCancel {
            resource.owner_reference = Some(record.subject_id.clone());
        }
        let subject = self.authorize(caller, action, resource, &[], action.as_str(), point)?;
        Ok((record, subject))
    }

    fn approval_failure(
        &self,
        caller: &Caller,
        approval_id: &str,
        err: AuthError,
        point: EnforcementPoint,
    ) -> AuthError {
        self.refuse(
            caller,
            Action::ApprovalDecide.as_str(),
            "approval",
            approval_id,
            approval_error_reason(&err),
            point,
        );
        err
    }

    // ----- subjects -----

    /// Register a subject with no roles or cases.
    ///
    /// # Errors
    /// Returns when not permitted or the id is taken.
    pub fn register_subject(
        &self,
        caller: &Caller,
        subject_id: &str,
        subject_type: SubjectType,
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        let resource = not_yet_created(ResourceType::User, subject_id);
        let scope = [format!("type:{}", subject_type.as_str())];
        self.authorize(
            caller,
            Action::UserCreate,
            resource,
            &scope,
            "register subject",
            point,
        )?;
        let subject = new_subject(subject_id, subject_type, &[], &[]);
        self.subjects.create(&subject)?;
        Ok(subject)
    }

    /// Give a subject roles and case memberships.
    ///
    /// # Errors
    /// Returns when not permitted, not yet approved, or the subject is unknown.
    pub fn grant(
        &self,
        caller: &Caller,
        subject_id: &str,
        roles: &[String],
        cases: &[String],
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        self.change_access(caller, subject_id, roles, cases, true, point)
    }

    /// Take roles and case memberships away from a subject.
    ///
    /// # Errors
    /// Returns when not permitted, not yet approved, or the subject is unknown.
    pub fn revoke(
        &self,
        caller: &Caller,
        subject_id: &str,
        roles: &[String],
        cases: &[String],
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        self.change_access(caller, subject_id, roles, cases, false, point)
    }

    fn change_access(
        &self,
        caller: &Caller,
        subject_id: &str,
        roles: &[String],
        cases: &[String],
        add: bool,
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        let scope: Vec<String> = roles
            .iter()
            .map(|role| format!("role:{role}"))
            .chain(cases.iter().map(|case| format!("case:{case}")))
            .collect();
        let action = if add {
            Action::UserAssignScope
        } else {
            Action::UserRevokeScope
        };
        self.authorize_user(caller, action, subject_id, &scope, point)?;
        self.subjects.update(subject_id, |subject| {
            edit_list(subject, "role", roles, add);
            edit_list(subject, "case_membership", cases, add);
        })
    }

    /// Disable a subject, which denies all of its later requests.
    ///
    /// # Errors
    /// Returns when not permitted, not yet approved, or the subject is unknown.
    pub fn disable_subject(
        &self,
        caller: &Caller,
        subject_id: &str,
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        self.authorize_user(caller, Action::UserDisable, subject_id, &[], point)?;
        self.subjects.update(subject_id, |subject| {
            subject.identity_status = IdentityStatus::Disabled;
        })
    }

    fn authorize_user(
        &self,
        caller: &Caller,
        action: Action,
        subject_id: &str,
        scope: &[String],
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        let Some(target) = self.subjects.get(subject_id)? else {
            self.refuse(
                caller,
                action.as_str(),
                "user",
                subject_id,
                ReasonCode::UnknownResource,
                point,
            );
            return Err(AuthError::UnknownSubject(subject_id.into()));
        };
        let resource = ResourceAttributes::new(
            ResourceType::User,
            subject_id,
            target.identity_status.as_str(),
            target.updated_at,
        );
        self.authorize(caller, action, resource, scope, action.as_str(), point)
    }

    // ----- policies -----

    /// Create a draft policy, which authorizes nothing until activated.
    ///
    /// # Errors
    /// Returns when not permitted or the draft is invalid.
    pub fn create_policy(
        &self,
        caller: &Caller,
        draft: PolicyDraft,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let author = self.authorize(
            caller,
            Action::PolicyCreate,
            not_yet_created(ResourceType::Policy, "new"),
            &[content_scope(&json!(draft))?],
            "create policy",
            point,
        )?;
        admin::create_policy(self.policies.as_ref(), draft, &author.subject_id)
    }

    /// Replace a draft's content as a new version.
    ///
    /// # Errors
    /// Returns when not permitted or the policy is no longer a draft.
    pub fn revise_policy(
        &self,
        caller: &Caller,
        policy_id: &str,
        draft: PolicyDraft,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let scope = [content_scope(&json!(draft))?];
        let author =
            self.authorize_policy(caller, Action::PolicyCreate, policy_id, &scope, point)?;
        admin::revise_policy(self.policies.as_ref(), policy_id, draft, &author.subject_id)
    }

    /// Record that someone other than the author reviewed a draft.
    ///
    /// # Errors
    /// Returns when not permitted or the reviewer wrote the draft.
    pub fn review_policy(
        &self,
        caller: &Caller,
        policy_id: &str,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let reviewer =
            self.authorize_policy(caller, Action::PolicyReview, policy_id, &[], point)?;
        admin::review_policy(self.policies.as_ref(), policy_id, &reviewer.subject_id)
    }

    /// Activate a reviewed policy.
    ///
    /// # Errors
    /// Returns when not permitted, not yet approved, or not reviewed.
    pub fn activate_policy(
        &self,
        caller: &Caller,
        policy_id: &str,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let actor = self.authorize_policy(caller, Action::PolicyActivate, policy_id, &[], point)?;
        if !admin::is_reviewed(&self.policies.get(policy_id)?) {
            return Err(AuthError::Administration(
                "policy must be reviewed before activation".into(),
            ));
        }
        admin::activate_policy(
            self.policies.as_ref(),
            policy_id,
            &actor.subject_id,
            actor.subject_type,
        )
    }

    /// Suspend an active policy.
    ///
    /// # Errors
    /// Returns when not permitted or not yet approved.
    pub fn suspend_policy(
        &self,
        caller: &Caller,
        policy_id: &str,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let actor = self.authorize_policy(caller, Action::PolicySuspend, policy_id, &[], point)?;
        admin::suspend_policy(
            self.policies.as_ref(),
            policy_id,
            &actor.subject_id,
            actor.subject_type,
        )
    }

    /// Revoke a policy.
    ///
    /// # Errors
    /// Returns when not permitted or not yet approved.
    pub fn revoke_policy(
        &self,
        caller: &Caller,
        policy_id: &str,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let actor = self.authorize_policy(caller, Action::PolicyRevoke, policy_id, &[], point)?;
        admin::revoke_policy(
            self.policies.as_ref(),
            policy_id,
            &actor.subject_id,
            actor.subject_type,
        )
    }

    /// Archive an expired or revoked policy.
    ///
    /// # Errors
    /// Returns when not permitted or in the wrong lifecycle.
    pub fn archive_policy(
        &self,
        caller: &Caller,
        policy_id: &str,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let actor = self.authorize_policy(caller, Action::PolicyArchive, policy_id, &[], point)?;
        admin::archive_policy(
            self.policies.as_ref(),
            policy_id,
            &actor.subject_id,
            actor.subject_type,
        )
    }

    /// Restore an earlier stored version as a new version.
    ///
    /// # Errors
    /// Returns when not permitted, not yet approved, or never stored.
    pub fn rollback_policy_version(
        &self,
        caller: &Caller,
        policy_id: &str,
        version: &str,
        point: EnforcementPoint,
    ) -> Result<Policy, AuthError> {
        let scope = [format!("version:{version}")];
        let actor =
            self.authorize_policy(caller, Action::PolicyRollback, policy_id, &scope, point)?;
        admin::rollback_policy_version(
            self.policies.as_ref(),
            policy_id,
            version,
            &actor.subject_id,
            actor.subject_type,
        )
    }

    /// Every stored revision of a policy, oldest first.
    ///
    /// # Errors
    /// Returns when not permitted or not found.
    pub fn policy_history(
        &self,
        caller: &Caller,
        policy_id: &str,
        point: EnforcementPoint,
    ) -> Result<Vec<Policy>, AuthError> {
        self.authorize_policy(caller, Action::PolicyRead, policy_id, &[], point)?;
        self.policies.history(policy_id)
    }

    /// Evaluate a hypothetical request without logging it as a decision or
    /// touching approvals. The simulation itself is authorized and logged.
    ///
    /// # Errors
    /// Returns when not permitted.
    pub fn simulate(
        &self,
        caller: &Caller,
        request: &AuthorizationRequest,
        point: EnforcementPoint,
    ) -> Result<AuthorizationDecision, AuthError> {
        self.authorize(
            caller,
            Action::PolicySimulate,
            not_yet_created(ResourceType::Policy, "simulation"),
            &[],
            "simulate policy",
            point,
        )?;
        Ok(self.evaluator(point).simulate(request))
    }

    fn authorize_policy(
        &self,
        caller: &Caller,
        action: Action,
        policy_id: &str,
        scope: &[String],
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        let policy = self.policies.get(policy_id).inspect_err(|_| {
            self.refuse(
                caller,
                action.as_str(),
                "policy",
                policy_id,
                ReasonCode::UnknownResource,
                point,
            );
        })?;
        let mut resource = ResourceAttributes::new(
            ResourceType::Policy,
            policy_id,
            policy.lifecycle_state.as_str(),
            policy.updated_at,
        );
        resource.created_by = Some(policy.created_by);
        self.authorize(caller, action, resource, scope, action.as_str(), point)
    }

    // ----- decision log -----

    /// Query decisions.
    ///
    /// # Errors
    /// Returns when not permitted.
    pub fn query_decisions(
        &self,
        caller: &Caller,
        query: &DecisionQuery,
        point: EnforcementPoint,
    ) -> Result<Vec<DecisionLogRecord>, AuthError> {
        self.authorize_log(caller, Action::DecisionLogRead, &[], point)?;
        self.decision_log.query_decisions(query)
    }

    /// Verify the decision log's hash chain.
    ///
    /// # Errors
    /// Returns when not permitted.
    pub fn verify_decision_log(
        &self,
        caller: &Caller,
        point: EnforcementPoint,
    ) -> Result<TamperReport, AuthError> {
        self.authorize_log(caller, Action::DecisionLogRead, &[], point)?;
        self.decision_log.detect_log_tampering()
    }

    /// Export the decision log.
    ///
    /// # Errors
    /// Returns when not permitted or not yet approved.
    pub fn export_decision_log(
        &self,
        caller: &Caller,
        point: EnforcementPoint,
    ) -> Result<Value, AuthError> {
        self.authorize_log(caller, Action::DecisionLogExport, &[], point)?;
        self.decision_log.export_decision_log()
    }

    /// Store a labelled snapshot of the decision log. Live records are kept.
    ///
    /// # Errors
    /// Returns when not permitted or the label is in use.
    pub fn archive_decision_log(
        &self,
        caller: &Caller,
        label: &str,
        point: EnforcementPoint,
    ) -> Result<usize, AuthError> {
        let scope = [format!("label:{label}")];
        self.authorize_log(caller, Action::DecisionLogArchive, &scope, point)?;
        self.decision_log.archive_decision_log(label)
    }

    fn authorize_log(
        &self,
        caller: &Caller,
        action: Action,
        scope: &[String],
        point: EnforcementPoint,
    ) -> Result<Subject, AuthError> {
        let resource = ResourceAttributes::new(
            ResourceType::DecisionLog,
            "decision_log",
            "active",
            DateTime::UNIX_EPOCH,
        );
        self.authorize(caller, action, resource, scope, action.as_str(), point)
    }
}

/// Turn any decision other than allow into an error.
///
/// # Errors
/// Returns the approval to obtain, or the refusal.
pub fn require_allow(decision: &AuthorizationDecision) -> Result<(), AuthError> {
    match (decision.effect, &decision.approval_id) {
        (DecisionEffect::Allow, _) => Ok(()),
        (DecisionEffect::PendingApproval, Some(id)) => Err(AuthError::ApprovalRequired(id.clone())),
        _ => Err(AuthError::Unauthorized(format!(
            "{} ({})",
            decision.reason_code.as_str(),
            decision.decision_id
        ))),
    }
}

/// Resource that does not exist yet. The fixed timestamp keeps an approval
/// valid when the same creation is resubmitted.
fn not_yet_created(resource_type: ResourceType, resource_id: &str) -> ResourceAttributes {
    ResourceAttributes::new(resource_type, resource_id, "new", DateTime::UNIX_EPOCH)
}

/// Scope entry that binds an approval to submitted content.
///
/// # Errors
/// Returns serialization errors.
pub fn content_scope(content: &Value) -> Result<String, AuthError> {
    sha256_canonical(content)
        .map(|hash| format!("content:{hash}"))
        .map_err(|err| AuthError::Serialization(err.to_string()))
}

fn baseline_policy(
    subject: &str,
    resource_type: ResourceType,
    action: Action,
    created_by: &str,
) -> Policy {
    let mut conditions = Map::new();
    if subject == "role:custodian"
        && matches!(
            action,
            Action::EvidenceInspect | Action::EvidenceRelease | Action::EvidenceReject
        )
    {
        conditions.insert("quarantine_access".into(), json!(true));
    }
    if action == Action::ApprovalCancel {
        conditions.insert("require_owner".into(), json!(true));
    }
    let policy_type = match resource_type {
        ResourceType::Evidence => PolicyKind::Evidence,
        ResourceType::Approval => PolicyKind::Approval,
        ResourceType::Job => PolicyKind::Job,
        _ => PolicyKind::Administrative,
    };
    let mut policy = PolicyDraft {
        policy_type,
        subject: subject.into(),
        action: action.as_str().into(),
        resource: format!("{}:*", resource_type.as_str()),
        effect: hideeyesaw_domain::PolicyEffect::Allow,
        conditions,
        priority: 100,
        obligations: Vec::new(),
        approval_requirement: None,
        valid_from: None,
        expires_at: None,
        reason: Some("bootstrap baseline".into()),
    }
    .into_policy(created_by);
    policy.lifecycle_state = PolicyLifecycle::Active;
    policy
}
