//! Normalized authorization request model.

use chrono::{DateTime, Utc};
use hideeyesaw_domain::SchemaVersion;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::action::Action;
use crate::error::AuthError;
use crate::resource::ResourceAttributes;
use crate::subject::{IdentityStatus, Subject};

/// Longest a request may wait between being made and being evaluated.
pub const MAX_REQUEST_AGE_SECONDS: u64 = 300;

/// Environment attributes for policy evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentContext {
    /// Current evaluation time (UTC).
    pub current_time: DateTime<Utc>,
    /// Authentication strength observed for this request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_strength: Option<String>,
    /// Device trust state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_trust_state: Option<String>,
    /// Network state label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_state: Option<String>,
    /// Session state label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_state: Option<String>,
    /// Case state label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_state: Option<String>,
    /// Update state label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_state: Option<String>,
    /// Approval context reference (approval_id) when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_context: Option<String>,
    /// Emergency mode flag.
    pub emergency_mode: bool,
    /// Policy version pin (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    /// Maximum request age accepted (seconds); stale beyond this fails closed.
    pub max_request_age_seconds: u64,
    /// Extra non-secret environment attributes.
    #[serde(default)]
    pub attributes: Map<String, Value>,
}

impl Default for EnvironmentContext {
    fn default() -> Self {
        Self {
            current_time: Utc::now(),
            authentication_strength: None,
            device_trust_state: None,
            network_state: None,
            session_state: None,
            case_state: None,
            update_state: None,
            approval_context: None,
            emergency_mode: false,
            policy_version: None,
            max_request_age_seconds: MAX_REQUEST_AGE_SECONDS,
            attributes: Map::new(),
        }
    }
}

/// Normalized authorization request.
///
/// Must not contain passwords, tokens, private keys, or raw sensitive evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Request identifier.
    pub request_id: String,
    /// Subject.
    pub subject: Subject,
    /// Action.
    pub action: Action,
    /// Trusted resource attributes.
    pub resource: ResourceAttributes,
    /// Environment context.
    pub environment: EnvironmentContext,
    /// Purpose / justification (non-secret).
    pub purpose: String,
    /// Requested at (UTC).
    pub requested_at: DateTime<Utc>,
    /// Request nonce (anti-replay).
    pub request_nonce: String,
    /// Client reference (non-authoritative).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_reference: Option<String>,
    /// Correlation id.
    pub correlation_id: String,
    /// Requested scope strings.
    #[serde(default)]
    pub requested_scope: Vec<String>,
    /// Whether the client attempted to bypass the evaluator.
    #[serde(default)]
    pub bypass_attempt: bool,
}

impl AuthorizationRequest {
    /// Validate structural requirements. Fail closed on problems.
    ///
    /// # Errors
    /// Returns [`AuthError`] for invalid / stale / unknown subjects.
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.request_id.trim().is_empty() {
            return Err(AuthError::InvalidRequest("request_id required".into()));
        }
        if self.subject.subject_id.trim().is_empty() {
            return Err(AuthError::UnknownSubject("empty subject_id".into()));
        }
        if !self.subject.identity_status.is_authorizable() {
            return Err(AuthError::UnknownSubject(format!(
                "subject {} status {}",
                self.subject.subject_id,
                self.subject.identity_status.as_str()
            )));
        }
        if self.resource.resource_id.trim().is_empty() {
            return Err(AuthError::UnknownResource("empty resource_id".into()));
        }
        if self.resource.lifecycle_state.trim().is_empty() {
            return Err(AuthError::InvalidRequest(
                "resource lifecycle_state required".into(),
            ));
        }
        if self.request_nonce.trim().is_empty() {
            return Err(AuthError::InvalidRequest("request_nonce required".into()));
        }
        if self.correlation_id.trim().is_empty() {
            return Err(AuthError::InvalidRequest("correlation_id required".into()));
        }
        if self.purpose.trim().is_empty() {
            return Err(AuthError::InvalidRequest("purpose required".into()));
        }
        if self.bypass_attempt {
            return Err(AuthError::BypassAttempt(
                "client attempted to bypass the authorization evaluator".into(),
            ));
        }
        let age = self
            .environment
            .current_time
            .signed_duration_since(self.requested_at)
            .num_seconds()
            .unsigned_abs();
        if age > self.environment.max_request_age_seconds {
            return Err(AuthError::StaleContext(format!(
                "request age {age}s exceeds max {}",
                self.environment.max_request_age_seconds
            )));
        }
        // Reject obvious secret-bearing keys in purpose/attributes.
        reject_secret_keys(&self.subject.attributes)?;
        reject_secret_keys(&self.resource.attributes)?;
        reject_secret_keys(&self.environment.attributes)?;
        Ok(())
    }
}

fn reject_secret_keys(map: &Map<String, Value>) -> Result<(), AuthError> {
    const FORBIDDEN: &[&str] = &[
        "password",
        "token",
        "secret",
        "private_key",
        "api_key",
        "credential",
        "raw_evidence",
    ];
    for key in map.keys() {
        let lower = key.to_ascii_lowercase();
        if FORBIDDEN.iter().any(|f| lower.contains(f)) {
            return Err(AuthError::InvalidRequest(format!(
                "forbidden sensitive key in authorization context: {key}"
            )));
        }
    }
    Ok(())
}

/// Marker for unknown subject used in deny paths.
#[must_use]
pub fn unknown_identity_status() -> IdentityStatus {
    IdentityStatus::Unknown
}
