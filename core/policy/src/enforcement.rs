//! Server-side authorization enforcement helpers.

use crate::decision::{AuthorizationDecision, DecisionEffect};
use crate::error::AuthError;
use crate::evaluator::AuthorizationEvaluator;
use crate::request::AuthorizationRequest;

/// Authorize a request or return a structured unauthorized error.
///
/// # Errors
/// Returns [`AuthError::Unauthorized`] unless the decision effect is allow.
pub fn authorize_or_deny(
    evaluator: &AuthorizationEvaluator<'_>,
    request: &AuthorizationRequest,
) -> Result<AuthorizationDecision, AuthError> {
    let decision = evaluator.evaluate(request);
    require_effect(&decision, DecisionEffect::Allow)?;
    Ok(decision)
}

/// Require a specific decision effect.
///
/// # Errors
/// Returns unauthorized when the effect does not match.
pub fn require_effect(
    decision: &AuthorizationDecision,
    expected: DecisionEffect,
) -> Result<(), AuthError> {
    if decision.effect == expected {
        return Ok(());
    }
    Err(AuthError::Unauthorized(format!(
        "authorization {} ({})",
        decision.effect.as_str(),
        decision.reason_code.as_str()
    )))
}

/// Map a vault/intake actor string into a coarse enforcement check that still
/// goes through the evaluator when a full request is available.
pub fn deny_message(decision: &AuthorizationDecision) -> String {
    format!(
        "denied:{}:{}",
        decision.reason_code.as_str(),
        decision.decision_id
    )
}
