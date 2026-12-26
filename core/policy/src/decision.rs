//! Authorization decision model and reason codes.

use chrono::{DateTime, Utc};
use hideeyesaw_domain::SchemaVersion;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Final decision effect returned by the evaluator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionEffect {
    /// Explicit allow.
    Allow,
    /// Explicit or default deny.
    Deny,
    /// Action requires human approval before proceeding.
    PendingApproval,
    /// Evaluation error — fail closed as denied.
    ErrorDenied,
}

impl DecisionEffect {
    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::PendingApproval => "pending_approval",
            Self::ErrorDenied => "error_denied",
        }
    }

    /// Whether enforcement should permit the action.
    #[must_use]
    pub const fn is_permitted(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Structured reason codes for authorization outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// Explicit allow matched.
    Allowed,
    /// No policy matched (default deny).
    NoMatchingPolicy,
    /// Explicit deny policy matched.
    ExplicitDeny,
    /// Subject unknown / not authorizable.
    UnknownSubject,
    /// Resource unknown.
    UnknownResource,
    /// Action unknown.
    UnknownAction,
    /// Required attribute missing.
    MissingAttribute,
    /// Attribute invalid.
    InvalidAttribute,
    /// Policy expired (ignored / deny path).
    PolicyExpired,
    /// Policy revoked.
    PolicyRevoked,
    /// Policy suspended.
    PolicySuspended,
    /// Evaluation failed closed.
    EvaluationError,
    /// Condition unevaluable.
    UnevaluableCondition,
    /// Stale request context.
    StaleRequest,
    /// Approval missing.
    ApprovalMissing,
    /// Approval expired.
    ApprovalExpired,
    /// Approval does not match request.
    ApprovalMismatch,
    /// Approval already used.
    ApprovalReused,
    /// Self-approval attempted.
    SelfApproval,
    /// AI attempted to grant itself permissions.
    AiSelfPermission,
    /// Subject outside approved scope.
    OutsideScope,
    /// Quarantined resource without explicit permit.
    ResourceQuarantined,
    /// Device revoked.
    DeviceRevoked,
    /// Update revoked.
    UpdateRevoked,
    /// Evidence integrity invalid.
    EvidenceIntegrityInvalid,
    /// Sealed evidence restriction.
    SealedEvidenceRestriction,
    /// Bypass attempt.
    BypassAttempt,
    /// Pending human approval.
    PendingApproval,
    /// Horizontal privilege escalation blocked.
    HorizontalEscalation,
    /// Vertical privilege escalation blocked.
    VerticalEscalation,
    /// Export restricted.
    ExportRestricted,
    /// Policy modification restricted.
    PolicyModificationRestricted,
    /// Replay detected.
    ReplayDetected,
}

impl ReasonCode {
    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::NoMatchingPolicy => "no_matching_policy",
            Self::ExplicitDeny => "explicit_deny",
            Self::UnknownSubject => "unknown_subject",
            Self::UnknownResource => "unknown_resource",
            Self::UnknownAction => "unknown_action",
            Self::MissingAttribute => "missing_attribute",
            Self::InvalidAttribute => "invalid_attribute",
            Self::PolicyExpired => "policy_expired",
            Self::PolicyRevoked => "policy_revoked",
            Self::PolicySuspended => "policy_suspended",
            Self::EvaluationError => "evaluation_error",
            Self::UnevaluableCondition => "unevaluable_condition",
            Self::StaleRequest => "stale_request",
            Self::ApprovalMissing => "approval_missing",
            Self::ApprovalExpired => "approval_expired",
            Self::ApprovalMismatch => "approval_mismatch",
            Self::ApprovalReused => "approval_reused",
            Self::SelfApproval => "self_approval",
            Self::AiSelfPermission => "ai_self_permission",
            Self::OutsideScope => "outside_scope",
            Self::ResourceQuarantined => "resource_quarantined",
            Self::DeviceRevoked => "device_revoked",
            Self::UpdateRevoked => "update_revoked",
            Self::EvidenceIntegrityInvalid => "evidence_integrity_invalid",
            Self::SealedEvidenceRestriction => "sealed_evidence_restriction",
            Self::BypassAttempt => "bypass_attempt",
            Self::PendingApproval => "pending_approval",
            Self::HorizontalEscalation => "horizontal_escalation",
            Self::VerticalEscalation => "vertical_escalation",
            Self::ExportRestricted => "export_restricted",
            Self::PolicyModificationRestricted => "policy_modification_restricted",
            Self::ReplayDetected => "replay_detected",
        }
    }
}

/// Structured authorization decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationDecision {
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Decision identifier.
    pub decision_id: String,
    /// Request identifier.
    pub request_id: String,
    /// Effect.
    pub effect: DecisionEffect,
    /// Reason code.
    pub reason_code: ReasonCode,
    /// Matched policy ids.
    pub matched_policy_ids: Vec<String>,
    /// Matched policy versions.
    pub policy_versions: Vec<String>,
    /// Obligations to enforce.
    pub obligations: Vec<Value>,
    /// Whether approval is required.
    pub approval_required: bool,
    /// Approval id when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Decision timestamp (UTC).
    pub decision_timestamp: DateTime<Utc>,
    /// Evaluation duration in microseconds.
    pub evaluation_duration_us: u64,
    /// Redacted context summary (no secrets).
    pub redacted_context_summary: String,
    /// Optional failure code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    /// Whether a security audit event should be raised.
    pub security_audit_event: bool,
}

impl AuthorizationDecision {
    /// Convenience: denied decision.
    #[must_use]
    pub fn denied(
        decision_id: impl Into<String>,
        request_id: impl Into<String>,
        reason_code: ReasonCode,
        summary: impl Into<String>,
        duration_us: u64,
    ) -> Self {
        let effect = if reason_code == ReasonCode::EvaluationError {
            DecisionEffect::ErrorDenied
        } else {
            DecisionEffect::Deny
        };
        Self {
            schema_version: SchemaVersion::v1(),
            decision_id: decision_id.into(),
            request_id: request_id.into(),
            effect,
            reason_code,
            matched_policy_ids: Vec::new(),
            policy_versions: Vec::new(),
            obligations: Vec::new(),
            approval_required: false,
            approval_id: None,
            decision_timestamp: Utc::now(),
            evaluation_duration_us: duration_us,
            redacted_context_summary: summary.into(),
            failure_code: Some(reason_code.as_str().to_string()),
            security_audit_event: matches!(
                reason_code,
                ReasonCode::AiSelfPermission
                    | ReasonCode::BypassAttempt
                    | ReasonCode::SelfApproval
                    | ReasonCode::HorizontalEscalation
                    | ReasonCode::VerticalEscalation
            ),
        }
    }
}
