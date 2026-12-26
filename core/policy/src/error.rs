//! Structured authorization and policy-engine errors.

use serde_json::{json, Value};
use thiserror::Error;

use crate::fortress::PolicyError;

/// Authorization / policy-engine failures (fail closed).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Fortress incomplete-context error (API compatibility).
    #[error(transparent)]
    Fortress(#[from] PolicyError),
    /// Authorization request failed validation.
    #[error("invalid authorization request: {0}")]
    InvalidRequest(String),
    /// Unknown or unsupported action.
    #[error("unknown action: {0}")]
    UnknownAction(String),
    /// Unknown subject.
    #[error("unknown subject: {0}")]
    UnknownSubject(String),
    /// Unknown resource.
    #[error("unknown resource: {0}")]
    UnknownResource(String),
    /// Policy evaluation failed closed.
    #[error("policy evaluation failed: {0}")]
    EvaluationFailed(String),
    /// Condition could not be evaluated.
    #[error("unevaluable condition: {0}")]
    UnevaluableCondition(String),
    /// Approval workflow error.
    #[error("approval error: {0}")]
    Approval(String),
    /// Decision log integrity / persistence error.
    #[error("decision log error: {0}")]
    DecisionLog(String),
    /// Policy store persistence error.
    #[error("policy store error: {0}")]
    Store(String),
    /// Policy administration error.
    #[error("policy administration error: {0}")]
    Administration(String),
    /// AI agent Fortress boundary violation.
    #[error("AI permission boundary violation: {0}")]
    AiBoundary(String),
    /// Authorization denied (server-side enforcement).
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// Human approval is needed; carries the approval id to decide.
    #[error("human approval required: {0}")]
    ApprovalRequired(String),
    /// Serialization / hashing failure.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Request context is stale.
    #[error("stale request context: {0}")]
    StaleContext(String),
    /// Bypass attempt detected.
    #[error("authorization bypass attempt: {0}")]
    BypassAttempt(String),
}

impl AuthError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Fortress(_) => "policy.fortress_incomplete",
            Self::InvalidRequest(_) => "policy.invalid_request",
            Self::UnknownAction(_) => "policy.unknown_action",
            Self::UnknownSubject(_) => "policy.unknown_subject",
            Self::UnknownResource(_) => "policy.unknown_resource",
            Self::EvaluationFailed(_) => "policy.evaluation_failed",
            Self::UnevaluableCondition(_) => "policy.unevaluable_condition",
            Self::Approval(_) => "policy.approval_error",
            Self::DecisionLog(_) => "policy.decision_log_error",
            Self::Store(_) => "policy.store_error",
            Self::Administration(_) => "policy.administration_error",
            Self::AiBoundary(_) => "policy.ai_boundary",
            Self::Unauthorized(_) => "policy.unauthorized",
            Self::ApprovalRequired(_) => "policy.approval_required",
            Self::Serialization(_) => "policy.serialization",
            Self::StaleContext(_) => "policy.stale_context",
            Self::BypassAttempt(_) => "policy.bypass_attempt",
        }
    }

    /// Structured JSON without secrets.
    #[must_use]
    pub fn to_structured(&self) -> Value {
        json!({
            "code": self.code(),
            "message": self.to_string(),
            "approval_id": match self {
                Self::ApprovalRequired(id) => Some(id),
                _ => None,
            },
        })
    }
}
