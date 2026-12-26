//! Policy condition evaluation (fail closed).

use chrono::{DateTime, Utc};
use hideeyesaw_domain::Policy;
use serde_json::Value;

use crate::error::AuthError;
use crate::request::AuthorizationRequest;

/// Evaluate policy conditions against a request. Fail closed on unevaluable conditions.
///
/// # Errors
/// Returns [`AuthError::UnevaluableCondition`] or [`AuthError::EvaluationFailed`].
pub fn evaluate_conditions(
    policy: &Policy,
    request: &AuthorizationRequest,
) -> Result<bool, AuthError> {
    // valid_from / expires_at on policy (and conditions fallback).
    let now = request.environment.current_time;
    if let Some(valid_from) = policy_valid_from(policy)? {
        if now < valid_from {
            return Ok(false);
        }
    }
    if let Some(expires_at) = policy.expires_at {
        if now >= expires_at {
            return Ok(false);
        }
    }

    for (key, value) in &policy.conditions {
        match key.as_str() {
            "obligations" | "approval_requirement" | "reason" | "valid_from" => {
                // Structural metadata mirrored into conditions for legacy rows.
                continue;
            }
            "environment" => {
                let expected = value.as_str().ok_or_else(|| {
                    AuthError::UnevaluableCondition("environment must be string".into())
                })?;
                let actual = request
                    .environment
                    .attributes
                    .get("environment")
                    .and_then(Value::as_str)
                    .or(request.environment.network_state.as_deref());
                if actual != Some(expected) {
                    return Ok(false);
                }
            }
            "authentication_strength_min" => {
                let required = value.as_str().ok_or_else(|| {
                    AuthError::UnevaluableCondition(
                        "authentication_strength_min must be string".into(),
                    )
                })?;
                let actual = request
                    .environment
                    .authentication_strength
                    .as_deref()
                    .unwrap_or(
                        request
                            .subject
                            .authentication_context
                            .authentication_strength
                            .as_str(),
                    );
                if !strength_satisfies(actual, required) {
                    return Ok(false);
                }
            }
            "clearance_min" => {
                let required = value.as_str().ok_or_else(|| {
                    AuthError::UnevaluableCondition("clearance_min must be string".into())
                })?;
                let actual = request.subject.attr_str("clearance").ok_or_else(|| {
                    AuthError::EvaluationFailed("missing required attribute: clearance".into())
                })?;
                if clearance_rank(actual) < clearance_rank(required) {
                    return Ok(false);
                }
            }
            "case_membership_required" => {
                let required = value.as_bool().ok_or_else(|| {
                    AuthError::UnevaluableCondition("case_membership_required must be bool".into())
                })?;
                if required {
                    let case_id = request.resource.case_reference.as_deref().ok_or_else(|| {
                        AuthError::EvaluationFailed(
                            "missing required attribute: case_reference".into(),
                        )
                    })?;
                    if !request.subject.member_of_case(case_id)
                        && !request.subject.authorization_scope.iter().any(|s| {
                            s == case_id || s == &format!("case:{case_id}") || s == "case:*"
                        })
                    {
                        return Ok(false);
                    }
                }
            }
            "quarantine_access" => {
                let allowed = value.as_bool().ok_or_else(|| {
                    AuthError::UnevaluableCondition("quarantine_access must be bool".into())
                })?;
                if request.resource.is_quarantined() && !allowed {
                    return Ok(false);
                }
            }
            "require_owner" => {
                let required = value.as_bool().ok_or_else(|| {
                    AuthError::UnevaluableCondition("require_owner must be bool".into())
                })?;
                if required {
                    let owner = request.resource.owner_reference.as_deref().ok_or_else(|| {
                        AuthError::EvaluationFailed(
                            "missing required attribute: owner_reference".into(),
                        )
                    })?;
                    if owner != request.subject.subject_id {
                        return Ok(false);
                    }
                }
            }
            "device_trust_state" => {
                let expected = value.as_str().ok_or_else(|| {
                    AuthError::UnevaluableCondition("device_trust_state must be string".into())
                })?;
                if request.environment.device_trust_state.as_deref() != Some(expected) {
                    return Ok(false);
                }
            }
            "emergency_mode" => {
                let expected = value.as_bool().ok_or_else(|| {
                    AuthError::UnevaluableCondition("emergency_mode must be bool".into())
                })?;
                if request.environment.emergency_mode != expected {
                    return Ok(false);
                }
            }
            "subject_type" => {
                let expected = value.as_str().ok_or_else(|| {
                    AuthError::UnevaluableCondition("subject_type must be string".into())
                })?;
                if request.subject.subject_type.as_str() != expected {
                    return Ok(false);
                }
            }
            other => {
                // Unknown condition keys fail closed.
                return Err(AuthError::UnevaluableCondition(format!(
                    "unknown condition key: {other}"
                )));
            }
        }
    }
    Ok(true)
}

fn policy_valid_from(policy: &Policy) -> Result<Option<DateTime<Utc>>, AuthError> {
    if let Some(vf) = policy.valid_from {
        return Ok(Some(vf));
    }
    match policy.conditions.get("valid_from") {
        None => Ok(None),
        Some(Value::String(s)) => DateTime::parse_from_rfc3339(s)
            .map(|dt| Some(dt.with_timezone(&Utc)))
            .map_err(|err| AuthError::UnevaluableCondition(format!("valid_from: {err}"))),
        Some(_) => Err(AuthError::UnevaluableCondition(
            "valid_from must be RFC3339 string".into(),
        )),
    }
}

fn clearance_rank(label: &str) -> u8 {
    match label {
        "public" => 1,
        "internal" => 2,
        "confidential" => 3,
        "restricted" => 4,
        "secret" => 5,
        _ => 0,
    }
}

fn strength_satisfies(actual: &str, required: &str) -> bool {
    strength_rank(actual) >= strength_rank(required)
}

fn strength_rank(label: &str) -> u8 {
    match label {
        "none" => 0,
        "password" => 1,
        "mtls" | "certificate" => 2,
        "mfa" => 3,
        "hardware_key" => 4,
        _ => 0,
    }
}

/// Collect obligations from policy fields / conditions.
#[must_use]
pub fn collect_obligations(policy: &Policy) -> Vec<Value> {
    if !policy.obligations.is_empty() {
        return policy.obligations.clone();
    }
    policy
        .conditions
        .get("obligations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// Collect approval requirement object from policy fields / conditions.
#[must_use]
pub fn collect_approval_requirement(policy: &Policy) -> Option<Value> {
    policy
        .approval_requirement
        .clone()
        .or_else(|| policy.conditions.get("approval_requirement").cloned())
}
