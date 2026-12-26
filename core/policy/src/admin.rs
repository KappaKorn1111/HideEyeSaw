//! Policy lifecycle administration.

use chrono::Utc;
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

/// Create a draft policy (does not authorize until activated).
///
/// # Errors
/// Returns validation / store errors.
pub fn create_policy(
    store: &dyn PolicyStore,
    policy_type: PolicyKind,
    subject: impl Into<String>,
    action: impl Into<String>,
    resource: impl Into<String>,
    effect: PolicyEffect,
    conditions: Map<String, Value>,
    priority: u32,
    created_by: impl Into<String>,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    if actor_type.is_ai_agent() {
        // AI may propose via drafts only when explicitly allowed by caller; creating
        // drafts is permitted, but activation is gated separately.
    }
    let now = Utc::now();
    let created_by = created_by.into();
    let policy = Policy {
        id: EntityId::new_v7(),
        entity_type: "policy".into(),
        schema_version: SchemaVersion::v1(),
        created_at: now,
        updated_at: now,
        lifecycle_state: PolicyLifecycle::Draft,
        labels: Labels::default(),
        metadata: Metadata::empty(),
        policy_type,
        subject: subject.into(),
        action: action.into(),
        resource: resource.into(),
        effect,
        conditions,
        priority,
        version: "1".into(),
        created_by,
        obligations: Vec::new(),
        approval_requirement: None,
        valid_from: None,
        expires_at: None,
        reason: None,
    };
    let report = validate_policy(&policy);
    if !report.syntax_ok || !report.semantic_ok {
        return Err(AuthError::Administration(format!(
            "invalid policy: {}",
            report.errors.join("; ")
        )));
    }
    store.put(policy.clone())?;
    Ok(policy)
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

/// Mark policy reviewed (metadata only; remains draft until activated).
///
/// # Errors
/// Returns store errors.
pub fn review_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    reviewer: &str,
) -> Result<Policy, AuthError> {
    let mut policy = store.get(policy_id)?;
    if policy.lifecycle_state != PolicyLifecycle::Draft {
        return Err(AuthError::Administration(
            "only draft policies can be reviewed".into(),
        ));
    }
    let mut meta = policy.metadata.as_map().clone();
    meta.insert("reviewed_by".into(), Value::String(reviewer.into()));
    policy.metadata =
        Metadata::from_map(meta).map_err(|err| AuthError::Administration(err.to_string()))?;
    policy.updated_at = Utc::now();
    store.put(policy.clone())?;
    Ok(policy)
}

/// Activate a draft policy. High-impact activations must be pre-authorized by caller.
///
/// # Errors
/// Returns when invalid / AI self-affecting / wrong lifecycle.
pub fn activate_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    let mut policy = store.get(policy_id)?;
    reject_ai_self_affecting(&policy, actor_id, actor_type)?;
    let report = validate_policy(&policy);
    if !report.syntax_ok || !report.semantic_ok {
        return Err(AuthError::Administration(format!(
            "invalid policy rejected before activation: {}",
            report.errors.join("; ")
        )));
    }
    policy
        .transition_to(
            PolicyLifecycle::Active,
            actor_id,
            Some("activate_policy".into()),
        )
        .map_err(|err| AuthError::Administration(err.to_string()))?;
    store.put(policy.clone())?;
    Ok(policy)
}

/// Suspend an active policy.
///
/// # Errors
/// Returns administration errors.
pub fn suspend_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    let mut policy = store.get(policy_id)?;
    reject_ai_self_affecting(&policy, actor_id, actor_type)?;
    policy
        .transition_to(
            PolicyLifecycle::Suspended,
            actor_id,
            Some("suspend_policy".into()),
        )
        .map_err(|err| AuthError::Administration(err.to_string()))?;
    store.put(policy.clone())?;
    Ok(policy)
}

/// Revoke a policy.
///
/// # Errors
/// Returns administration errors.
pub fn revoke_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    let mut policy = store.get(policy_id)?;
    reject_ai_self_affecting(&policy, actor_id, actor_type)?;
    let target = match policy.lifecycle_state {
        PolicyLifecycle::Active | PolicyLifecycle::Suspended => PolicyLifecycle::Revoked,
        other => {
            return Err(AuthError::Administration(format!(
                "cannot revoke from {}",
                other.as_str()
            )));
        }
    };
    policy
        .transition_to(target, actor_id, Some("revoke_policy".into()))
        .map_err(|err| AuthError::Administration(err.to_string()))?;
    store.put(policy.clone())?;
    Ok(policy)
}

/// Archive an expired or revoked policy.
///
/// # Errors
/// Returns administration errors.
pub fn archive_policy(
    store: &dyn PolicyStore,
    policy_id: &str,
    actor_id: &str,
) -> Result<Policy, AuthError> {
    let mut policy = store.get(policy_id)?;
    policy
        .transition_to(
            PolicyLifecycle::Archived,
            actor_id,
            Some("archive_policy".into()),
        )
        .map_err(|err| AuthError::Administration(err.to_string()))?;
    store.put(policy.clone())?;
    Ok(policy)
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

/// Explicit rollback: store a new version restoring prior selectors/effect.
///
/// # Errors
/// Returns store errors.
pub fn rollback_policy_version(
    store: &dyn PolicyStore,
    policy_id: &str,
    prior: &Policy,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<Policy, AuthError> {
    let mut current = store.get(policy_id)?;
    reject_ai_self_affecting(&current, actor_id, actor_type)?;
    if current.id != prior.id {
        return Err(AuthError::Administration(
            "rollback prior policy id mismatch".into(),
        ));
    }
    current.subject = prior.subject.clone();
    current.action = prior.action.clone();
    current.resource = prior.resource.clone();
    current.effect = prior.effect;
    current.conditions = prior.conditions.clone();
    current.priority = prior.priority;
    current.obligations = prior.obligations.clone();
    current.approval_requirement = prior.approval_requirement.clone();
    current.valid_from = prior.valid_from;
    current.expires_at = prior.expires_at;
    current.reason = prior.reason.clone();
    // Bump version string explicitly.
    let next = current
        .version
        .parse::<u64>()
        .unwrap_or(1)
        .saturating_add(1);
    current.version = next.to_string();
    current.updated_at = Utc::now();
    let mut meta = current.metadata.as_map().clone();
    meta.insert("rollback_of".into(), Value::String(prior.version.clone()));
    meta.insert("rollback_by".into(), Value::String(actor_id.into()));
    current.metadata =
        Metadata::from_map(meta).map_err(|err| AuthError::Administration(err.to_string()))?;
    store.put(current.clone())?;
    Ok(current)
}

fn reject_ai_self_affecting(
    policy: &Policy,
    actor_id: &str,
    actor_type: SubjectType,
) -> Result<(), AuthError> {
    if !actor_type.is_ai_agent() {
        return Ok(());
    }
    let affects_self = policy.subject.contains(actor_id)
        || policy.subject.contains("ai_agent")
        || policy.resource.contains(actor_id);
    if affects_self {
        return Err(AuthError::AiBoundary(
            "AI agent cannot activate or revoke policies affecting itself".into(),
        ));
    }
    // Fortress: AI may not activate/revoke policies in general for self-permission paths.
    Err(AuthError::AiBoundary(
        "AI agent cannot activate or revoke policies".into(),
    ))
}
