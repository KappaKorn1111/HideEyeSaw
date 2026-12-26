//! Authorization subject model.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Subject type for authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectType {
    /// Interactive human operator.
    HumanUser,
    /// Non-human service identity.
    ServiceIdentity,
    /// Scheduled job identity.
    ScheduledJob,
    /// Background worker identity.
    BackgroundWorker,
    /// AI agent (untrusted / restricted).
    AiAgent,
    /// System process.
    SystemProcess,
}

impl SubjectType {
    /// Schema string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanUser => "human_user",
            Self::ServiceIdentity => "service_identity",
            Self::ScheduledJob => "scheduled_job",
            Self::BackgroundWorker => "background_worker",
            Self::AiAgent => "ai_agent",
            Self::SystemProcess => "system_process",
        }
    }

    /// Parse subject type.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "human_user" => Some(Self::HumanUser),
            "service_identity" => Some(Self::ServiceIdentity),
            "scheduled_job" => Some(Self::ScheduledJob),
            "background_worker" => Some(Self::BackgroundWorker),
            "ai_agent" => Some(Self::AiAgent),
            "system_process" => Some(Self::SystemProcess),
            _ => None,
        }
    }

    /// Whether this subject may approve human-gated actions.
    #[must_use]
    pub const fn may_approve_human_actions(self) -> bool {
        matches!(self, Self::HumanUser)
    }

    /// Whether this subject is an AI agent.
    #[must_use]
    pub const fn is_ai_agent(self) -> bool {
        matches!(self, Self::AiAgent)
    }
}

/// Identity status for a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    /// Active and eligible for authorization checks.
    Active,
    /// Disabled — always denied.
    Disabled,
    /// Suspended — always denied.
    Suspended,
    /// Revoked — always denied.
    Revoked,
    /// Unknown — always denied.
    Unknown,
}

impl IdentityStatus {
    /// Whether the identity may proceed past subject resolution.
    #[must_use]
    pub const fn is_authorizable(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
            Self::Unknown => "unknown",
        }
    }
}

/// Authentication context (not authorization).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthenticationContext {
    /// Authentication strength label (e.g. `mfa`, `password`, `mtls`).
    pub authentication_strength: String,
    /// Session identifier (non-secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Authenticated at (UTC).
    pub authenticated_at: DateTime<Utc>,
    /// Issuer / method reference (non-secret).
    pub method: String,
}

/// Authorization subject.
///
/// Authentication success does **not** grant authorization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subject {
    /// Subject identifier.
    pub subject_id: String,
    /// Subject type.
    pub subject_type: SubjectType,
    /// Identity status.
    pub identity_status: IdentityStatus,
    /// Attribute bag (role, group, clearance, memberships, …).
    pub attributes: Map<String, Value>,
    /// Authentication context.
    pub authentication_context: AuthenticationContext,
    /// Declared authorization scope strings.
    pub authorization_scope: Vec<String>,
    /// Effective permission hints (never authoritative alone).
    pub effective_permissions: Vec<String>,
    /// Created at.
    pub created_at: DateTime<Utc>,
    /// Updated at.
    pub updated_at: DateTime<Utc>,
}

impl Subject {
    /// Attribute string helper.
    #[must_use]
    pub fn attr_str(&self, key: &str) -> Option<&str> {
        self.attributes.get(key).and_then(Value::as_str)
    }

    /// Whether the subject claims a role.
    #[must_use]
    pub fn has_role(&self, role: &str) -> bool {
        match self.attributes.get("role") {
            Some(Value::String(s)) => s == role,
            Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(role)),
            _ => false,
        }
    }

    /// Case membership check.
    #[must_use]
    pub fn member_of_case(&self, case_id: &str) -> bool {
        match self.attributes.get("case_membership") {
            Some(Value::String(s)) => s == case_id || s == "*",
            Some(Value::Array(items)) => items.iter().any(|v| {
                v.as_str()
                    .is_some_and(|s| s == case_id || s == "*" || s == "case:*")
            }),
            _ => false,
        }
    }
}
