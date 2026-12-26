//! Policy lifecycle administration.

use chrono::{DateTime, Utc};
use hideeyesaw_domain::{
    EntityId, Labels, Metadata, Policy, PolicyEffect, PolicyKind, PolicyLifecycle, SchemaVersion,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AuthError;
use crate::store::PolicyStore;
use crate::subject::SubjectType;

/// Result of syntax + semantic validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyValidationReport {
    /// Syntax validation passed.
    pub syntax_ok: bool,
    /// Semantic validation passed.
    pub semantic_ok: bool,
    /// Errors (non-secret).
    pub errors: Vec<String>,
}

/// Compare two policy versions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyVersionDiff {
    /// Left policy id/version.
    pub left: String,
    /// Right policy id/version.
    pub right: String,
    /// Changed field names.
    pub changed_fields: Vec<String>,
}

/// Policy content supplied by an author. Identity, version, author and
/// lifecycle are set by the engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDraft {
    /// Policy kind.
    pub policy_type: PolicyKind,
    /// Subject selector.
    pub subject: String,
    /// Action selector.
    pub action: String,
    /// Resource selector.
    pub resource: String,
    /// Effect.
    pub effect: PolicyEffect,
    /// Conditions.
    #[serde(default)]
    pub conditions: Map<String, Value>,
    /// Priority.
    #[serde(default)]
    pub priority: u32,
    /// Obligations.
    #[serde(default)]
    pub obligations: Vec<Value>,
    /// Approval requirement.
    #[serde(default)]
    pub approval_requirement: Option<Value>,
    /// Start of validity.
    #[serde(default)]
    pub valid_from: Option<DateTime<Utc>>,
    /// End of validity.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Reason.
    #[serde(default)]
    pub reason: Option<String>,
}

impl PolicyDraft {
    /// Build version 1 of a draft policy with this content.
    #[must_use]
    pub fn into_policy(self, created_by: &str) -> Policy {
        let now = Utc::now();
        Policy {
            id: EntityId::new_v7(),
            entity_type: "policy".into(),
            schema_version: SchemaVersion::v1(),
            created_at: now,
            updated_at: now,
            lifecycle_state: PolicyLifecycle::Draft,
            labels: Labels::default(),
            metadata: Metadata::empty(),
            policy_type: self.policy_type,
            subject: self.subject,
            action: self.action,
            resource: self.resource,
            effect: self.effect,
            conditions: self.conditions,
            priority: self.priority,
            version: "1".into(),
            created_by: created_by.into(),
            obligations: self.obligations,
            approval_requirement: self.approval_requirement,
            valid_from: self.valid_from,
            expires_at: self.expires_at,
            reason: self.reason,
        }
    }
}

/// Create a draft policy (does not authorize until activated).
///
/// # Errors
/// Returns validation / store errors.
pub fn create_policy(
    store: &dyn PolicyStore,
    draft: PolicyDraft,
    created_by: &str,
) -> Result<Policy, AuthError> {
    let policy = draft.into_policy(created_by);
    require_valid(&policy)?;
    store.create(policy.clone())?;
    Ok(policy)
}

/// Replace the content of a draft, as a new version that needs a new review.
///
/// # Errors
/// Returns when the policy is not a draft or the new content is invalid.
pub fn revise_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    draft: PolicyDraft,
    editor: &str,
) -> Result<Policy, AuthError> {
    let content = draft.into_policy(editor);
    store.update(policy_id, &mut |policy| {
        if policy.lifecycle_state != PolicyLifecycle::Draft {
            return Err(AuthError::Administration(
                "only draft policies can be revised".into(),
            ));
        }
        copy_content(policy, &content);
        policy.policy_type = content.policy_type;
        policy.created_by = editor.into();
        policy.metadata = Metadata::empty();
        bump_version(policy)?;
        require_valid(policy)
    })
}

fn copy_content(policy: &mut Policy, content: &Policy) {
    policy.subject = content.subject.clone();
    policy.action = content.action.clone();
    policy.resource = content.resource.clone();
    policy.effect = content.effect;
    policy.conditions = content.conditions.clone();
    policy.priority = content.priority;
    policy.obligations = content.obligations.clone();
    policy.approval_requirement = content.approval_requirement.clone();
    policy.valid_from = content.valid_from;
    policy.expires_at = content.expires_at;
    policy.reason = content.reason.clone();
}

fn bump_version(policy: &mut Policy) -> Result<(), AuthError> {
    let version: u64 = policy
        .version
        .parse()
        .map_err(|_| AuthError::Administration("policy version is not a number".into()))?;
    policy.version = version.saturating_add(1).to_string();
    policy.updated_at = Utc::now();
    Ok(())
}

fn require_valid(policy: &Policy) -> Result<(), AuthError> {
    let report = validate_policy(policy);
    if report.syntax_ok && report.semantic_ok {
        return Ok(());
    }
    Err(AuthError::Administration(format!(
        "invalid policy: {}",
        report.errors.join("; ")
    )))
}

fn set_metadata(policy: &mut Policy, key: &str, value: &str) -> Result<(), AuthError> {
    let mut meta = policy.metadata.as_map().clone();
    meta.insert(key.into(), Value::String(value.into()));
    policy.metadata =
        Metadata::from_map(meta).map_err(|err| AuthError::Administration(err.to_string()))?;
    Ok(())
}

/// Validate policy syntax and semantics separately.
#[must_use]
pub fn validate_policy(policy: &Policy) -> PolicyValidationReport {
    let mut errors = Vec::new();
    let mut syntax_ok = true;
    let mut semantic_ok = true;

    if policy.entity_type != "policy" {
        syntax_ok = false;
        errors.push("entity_type must be policy".into());
    }
    if policy.subject.trim().is_empty()
        || policy.action.trim().is_empty()
        || policy.resource.trim().is_empty()
    {
        syntax_ok = false;
        errors.push("subject/action/resource required".into());
    }
    if policy.version.trim().is_empty() || policy.created_by.trim().is_empty() {
        syntax_ok = false;
        errors.push("version/created_by required".into());
    }
    if policy.validate().is_err() {
        syntax_ok = false;
        errors.push("domain validate() failed".into());
    }

    // Semantic: unknown action strings are rejected before activation.
    if crate::action::parse_action(&policy.action).is_err()
        && policy.action != "*"
        && !policy.action.ends_with(".*")
    {
        semantic_ok = false;
        errors.push(format!("unknown action: {}", policy.action));
    }
    if let (Some(vf), Some(exp)) = (policy.valid_from, policy.expires_at) {
        if vf >= exp {
            semantic_ok = false;
            errors.push("valid_from must be before expires_at".into());
        }
    }
    // A policy cannot change its own authorization requirements via self-reference loops
    // in conditions that disable deny-by-default.
    if policy
        .conditions
        .get("disable_default_deny")
        .and_then(Value::as_bool)
        == Some(true)
    {
        semantic_ok = false;
        errors.push("policies cannot disable default-deny".into());
    }
    if policy
        .conditions
        .get("disable_decision_logging")
        .and_then(Value::as_bool)
        == Some(true)
    {
        semantic_ok = false;
        errors.push("policies cannot disable decision logging".into());
    }

    PolicyValidationReport {
        syntax_ok,
        semantic_ok,
        errors,
    }
}

/// Mark a draft reviewed by someone other than its author.
///
/// # Errors
/// Returns when the policy is not a draft or the reviewer wrote it.
pub fn review_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    reviewer: &str,
) -> Result<Policy, AuthError> {
    store.update(policy_id, &mut |policy| {
        if policy.lifecycle_state != PolicyLifecycle::Draft {
            return Err(AuthError::Administration(
                "only draft policies can be reviewed".into(),
            ));
        }
        if policy.created_by == reviewer {
            return Err(AuthError::Administration(
                "a policy must be reviewed by someone other than its author".into(),
            ));
        }
        set_metadata(policy, "reviewed_by", reviewer)?;
        policy.updated_at = Utc::now();
        Ok(())
    })
}

/// Whether the current draft content has been reviewed.
#[must_use]
pub fn is_reviewed(policy: &Policy) -> bool {
    policy.metadata.as_map().contains_key("reviewed_by")
}

/// Activate a reviewed draft or a suspended policy. Callers must authorize the
/// actor first.
///
/// # Errors
/// Returns when invalid, not reviewed, requested by an AI agent, or in the
/// wrong lifecycle.
pub fn activate_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    transition(
        store,
        policy_id,
        PolicyLifecycle::Active,
        actor_id,
        actor_type,
        "activate_policy",
    )
}

/// Suspend an active policy. Callers must authorize the actor first.
///
/// # Errors
/// Returns administration errors.
pub fn suspend_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    transition(
        store,
        policy_id,
        PolicyLifecycle::Suspended,
        actor_id,
        actor_type,
        "suspend_policy",
    )
}

/// Revoke a policy. Callers must authorize the actor first.
///
/// # Errors
/// Returns administration errors.
pub fn revoke_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    transition(
        store,
        policy_id,
        PolicyLifecycle::Revoked,
        actor_id,
        actor_type,
        "revoke_policy",
    )
}

/// Archive an expired or revoked policy. Callers must authorize the actor first.
///
/// # Errors
/// Returns administration errors.
pub fn archive_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    transition(
        store,
        policy_id,
        PolicyLifecycle::Archived,
        actor_id,
        actor_type,
        "archive_policy",
    )
}

fn transition(
    store: &dyn PolicyStore,
    policy_id: &str,
    target: PolicyLifecycle,
    actor_id: &str,
    actor_type: SubjectType,
    reason: &str,
) -> Result<Policy, AuthError> {
    reject_ai(actor_type)?;
    store.update(policy_id, &mut |policy| {
        if target == PolicyLifecycle::Active {
            require_valid(policy)?;
            if policy.lifecycle_state == PolicyLifecycle::Draft && !is_reviewed(policy) {
                return Err(AuthError::Administration(
                    "policy must be reviewed before activation".into(),
                ));
            }
        }
        policy
            .transition_to(target, actor_id, Some(reason.into()))
            .map(|_| ())
            .map_err(|err| AuthError::Administration(err.to_string()))
    })
}

/// Compare two policy documents.
#[must_use]
pub fn compare_policy_versions(left: &Policy, right: &Policy) -> PolicyVersionDiff {
    let mut changed = Vec::new();
    if left.subject != right.subject {
        changed.push("subject".into());
    }
    if left.action != right.action {
        changed.push("action".into());
    }
    if left.resource != right.resource {
        changed.push("resource".into());
    }
    if left.effect != right.effect {
        changed.push("effect".into());
    }
    if left.conditions != right.conditions {
        changed.push("conditions".into());
    }
    if left.priority != right.priority {
        changed.push("priority".into());
    }
    if left.obligations != right.obligations {
        changed.push("obligations".into());
    }
    if left.approval_requirement != right.approval_requirement {
        changed.push("approval_requirement".into());
    }
    if left.lifecycle_state != right.lifecycle_state {
        changed.push("lifecycle_state".into());
    }
    PolicyVersionDiff {
        left: format!("{}@{}", left.id, left.version),
        right: format!("{}@{}", right.id, right.version),
        changed_fields: changed,
    }
}

/// Restore the content of an earlier stored version, as a new version.
///
/// # Errors
/// Returns when that version was never in force or no longer validates.
pub fn rollback_policy_version(
    store: &dyn PolicyStore,
    policy_id: &str,
    version: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    reject_ai(actor_type)?;
    let prior = stored_version(store, policy_id, version)?;
    // Draft content may never have been reviewed.
    let was_in_force = store.history(policy_id)?.iter().any(|policy| {
        policy.version == version && policy.lifecycle_state == PolicyLifecycle::Active
    });
    if !was_in_force {
        return Err(AuthError::Administration(format!(
            "version {version} was never active"
        )));
    }
    store.update(policy_id, &mut |policy| {
        copy_content(policy, &prior);
        bump_version(policy)?;
        set_metadata(policy, "rollback_of", version)?;
        set_metadata(policy, "rollback_by", actor_id)?;
        require_valid(policy)
    })
}

/// Latest stored revision of a policy version.
///
/// # Errors
/// Returns when the version was never stored.
pub fn stored_version(
    store: &dyn PolicyStore,
    policy_id: &str,
    version: &str,
) -> Result<Policy, AuthError> {
    store
        .history(policy_id)?
        .into_iter()
        .rev()
        .find(|policy| policy.version == version)
        .ok_or_else(|| AuthError::Administration(format!("no stored version {version}")))
}

fn reject_ai(actor_type: SubjectType) -> Result<(), AuthError> {
    if actor_type.is_ai_agent() {
        return Err(AuthError::AiBoundary(
            "AI agent cannot change policies in force".into(),
        ));
    }
    Ok(())
}
