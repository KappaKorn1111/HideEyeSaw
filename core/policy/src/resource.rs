//! Trusted server-side resource attributes for authorization.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Protected resource type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceType {
    /// User resource.
    User,
    /// Case resource.
    Case,
    /// Evidence resource.
    Evidence,
    /// Job resource.
    Job,
    /// Device resource.
    Device,
    /// Update resource.
    Update,
    /// Policy resource (administration).
    Policy,
    /// Decision log resource.
    DecisionLog,
    /// Approval request resource.
    Approval,
    /// Whole-vault resource.
    Vault,
}

impl ResourceType {
    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Case => "case",
            Self::Evidence => "evidence",
            Self::Job => "job",
            Self::Device => "device",
            Self::Update => "update",
            Self::Policy => "policy",
            Self::DecisionLog => "decision_log",
            Self::Approval => "approval",
            Self::Vault => "vault",
        }
    }

    /// Parse resource type.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "user" => Some(Self::User),
            "case" => Some(Self::Case),
            "evidence" => Some(Self::Evidence),
            "job" => Some(Self::Job),
            "device" => Some(Self::Device),
            "update" => Some(Self::Update),
            "policy" => Some(Self::Policy),
            "decision_log" => Some(Self::DecisionLog),
            "approval" => Some(Self::Approval),
            "vault" => Some(Self::Vault),
            _ => None,
        }
    }
}

/// Resource attributes retrieved from trusted server-side sources only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceAttributes {
    /// Resource identifier.
    pub resource_id: String,
    /// Resource type.
    pub resource_type: ResourceType,
    /// Owner reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_reference: Option<String>,
    /// Classification label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<String>,
    /// Lifecycle state.
    pub lifecycle_state: String,
    /// Related case id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_reference: Option<String>,
    /// Related device id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_reference: Option<String>,
    /// Provenance status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_status: Option<String>,
    /// Integrity status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_status: Option<String>,
    /// Quarantine status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_status: Option<String>,
    /// Sensitivity label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
    /// Creating actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Created at.
    pub created_at: DateTime<Utc>,
    /// Updated at.
    pub updated_at: DateTime<Utc>,
    /// Extra trusted attributes.
    #[serde(default)]
    pub attributes: Map<String, Value>,
}

impl ResourceAttributes {
    /// Resource with only the attributes every request needs.
    #[must_use]
    pub fn new(
        resource_type: ResourceType,
        resource_id: impl Into<String>,
        lifecycle_state: impl Into<String>,
        updated_at: DateTime<Utc>,
    ) -> Self {
        Self {
            resource_id: resource_id.into(),
            resource_type,
            owner_reference: None,
            classification: None,
            lifecycle_state: lifecycle_state.into(),
            case_reference: None,
            device_reference: None,
            provenance_status: None,
            integrity_status: None,
            quarantine_status: None,
            sensitivity: None,
            created_by: None,
            created_at: updated_at,
            updated_at,
            attributes: Map::new(),
        }
    }

    /// Bind the resource to a case.
    #[must_use]
    pub fn in_case(mut self, case: impl Into<String>) -> Self {
        self.case_reference = Some(case.into());
        self
    }

    /// Canonical `type:id` selector form.
    #[must_use]
    pub fn selector(&self) -> String {
        format!("{}:{}", self.resource_type.as_str(), self.resource_id)
    }

    /// Whether the resource is quarantined.
    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.quarantine_status
            .as_deref()
            .is_some_and(|s| s == "quarantined" || s == "pending" || s == "true")
    }

    /// Whether the resource is revoked.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.lifecycle_state == "revoked"
    }

    /// Whether integrity is invalid.
    #[must_use]
    pub fn integrity_invalid(&self) -> bool {
        self.integrity_status
            .as_deref()
            .is_some_and(|s| s == "invalid" || s == "failed" || s == "broken")
    }

    /// Whether evidence is sealed.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.lifecycle_state == "sealed"
    }

    /// Deterministic resource state hash input (non-secret).
    #[must_use]
    pub fn state_fingerprint(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.resource_type.as_str(),
            self.resource_id,
            self.lifecycle_state,
            self.integrity_status.as_deref().unwrap_or(""),
            self.quarantine_status.as_deref().unwrap_or(""),
            self.updated_at.to_rfc3339()
        )
    }
}
