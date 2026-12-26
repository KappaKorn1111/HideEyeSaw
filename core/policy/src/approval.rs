//! Human-approval workflow for high-impact authorization.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use hideeyesaw_domain::{sha256_canonical, EntityId};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::action::Action;
use crate::error::AuthError;
use crate::request::AuthorizationRequest;
use crate::subject::SubjectType;

/// Approval lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// Approval not required.
    NotRequired,
    /// Approval requested.
    Requested,
    /// Waiting for approver(s).
    Pending,
    /// Approved.
    Approved,
    /// Rejected.
    Rejected,
    /// Expired.
    Expired,
    /// Cancelled.
    Cancelled,
    /// Executed (single-use consumed).
    Executed,
    /// Failed closed.
    Failed,
}

impl ApprovalState {
    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::Requested => "requested",
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Executed => "executed",
            Self::Failed => "failed",
        }
    }

    /// Whether the approval can still be used to authorize.
    #[must_use]
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Approved)
    }
}

/// Required approver type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproverType {
    /// Human user only.
    HumanUser,
    /// Any non-AI subject (still subject to human-only action rules).
    NonAi,
}

impl ApproverType {
    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanUser => "human_user",
            Self::NonAi => "non_ai",
        }
    }
}

/// Approval request bound to an exact authorization request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    /// Approval id.
    pub approval_id: String,
    /// Bound request id.
    pub request_id: String,
    /// Subject that requested the action.
    pub subject_id: String,
    /// Requested action string.
    pub requested_action: String,
    /// Resource id.
    pub resource_id: String,
    /// Hash of resource state at request time.
    pub resource_state_hash: String,
    /// Requested scope.
    pub requested_scope: Vec<String>,
    /// Reason.
    pub reason: String,
    /// Requested at.
    pub requested_at: DateTime<Utc>,
    /// Expires at.
    pub expires_at: DateTime<Utc>,
    /// Required approver type.
    pub required_approver_type: ApproverType,
    /// Approver ids (filled as approvals arrive).
    pub approver_ids: Vec<String>,
    /// Required number of distinct human approvers.
    pub required_approver_count: u32,
    /// Approval state.
    pub approval_state: ApprovalState,
    /// Decision timestamp.
    pub decision_timestamp: Option<DateTime<Utc>>,
    /// Decision reason.
    pub decision_reason: Option<String>,
    /// Policy version snapshot.
    pub policy_version: String,
    /// Created at.
    pub created_at: DateTime<Utc>,
    /// Updated at.
    pub updated_at: DateTime<Utc>,
    /// Bound request nonce (anti-replay).
    pub request_nonce: String,
    /// Whether reuse is explicitly allowed by policy.
    pub reuse_allowed: bool,
    /// Whether this approval has been consumed.
    pub consumed: bool,
}

/// In-memory approval store (server-side authoritative).
#[derive(Debug, Default, Clone)]
pub struct ApprovalStore {
    inner: Arc<Mutex<HashMap<String, ApprovalRecord>>>,
}

impl ApprovalStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an approval request bound to the authorization request.
    ///
    /// # Errors
    /// Returns approval errors for invalid inputs.
    pub fn request_approval(
        &self,
        request: &AuthorizationRequest,
        policy_version: impl Into<String>,
        ttl_seconds: i64,
        two_person: bool,
        reuse_allowed: bool,
        reason: impl Into<String>,
    ) -> Result<ApprovalRecord, AuthError> {
        let now = request.environment.current_time;
        let state_hash = hash_resource_state(request)?;
        // Two-person approval when explicitly required by policy.
        let required_approver_count = u32::from(two_person) + 1;
        // High-risk and all approval-gated actions require human approvers.
        let required_approver_type = ApproverType::HumanUser;
        let record = ApprovalRecord {
            approval_id: EntityId::new_v7().to_string(),
            request_id: request.request_id.clone(),
            subject_id: request.subject.subject_id.clone(),
            requested_action: request.action.as_str().to_string(),
            resource_id: request.resource.resource_id.clone(),
            resource_state_hash: state_hash,
            requested_scope: request.requested_scope.clone(),
            reason: reason.into(),
            requested_at: now,
            expires_at: now + Duration::seconds(ttl_seconds.max(1)),
            required_approver_type,
            approver_ids: Vec::new(),
            required_approver_count,
            approval_state: ApprovalState::Pending,
            decision_timestamp: None,
            decision_reason: None,
            policy_version: policy_version.into(),
            created_at: now,
            updated_at: now,
            request_nonce: request.request_nonce.clone(),
            reuse_allowed,
            consumed: false,
        };
        self.insert(record.clone())?;
        Ok(record)
    }

    fn insert(&self, record: ApprovalRecord) -> Result<(), AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Approval("approval store lock poisoned".into()))?;
        guard.insert(record.approval_id.clone(), record);
        Ok(())
    }

    /// Fetch by id.
    ///
    /// # Errors
    /// Returns when missing or lock poisoned.
    pub fn get(&self, approval_id: &str) -> Result<ApprovalRecord, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Approval("approval store lock poisoned".into()))?;
        guard
            .get(approval_id)
            .cloned()
            .ok_or_else(|| AuthError::Approval(format!("approval not found: {approval_id}")))
    }

    /// Approve an approval request.
    ///
    /// # Errors
    /// Fail closed on self-approval, AI approval, type mismatch, expiry, reuse.
    pub fn approve(
        &self,
        approval_id: &str,
        approver_id: &str,
        approver_type: SubjectType,
        now: DateTime<Utc>,
        decision_reason: impl Into<String>,
    ) -> Result<ApprovalRecord, AuthError> {
        let mut record = self.get(approval_id)?;
        self.refresh_expiry(&mut record, now)?;
        if record.approval_state == ApprovalState::Rejected {
            return Err(AuthError::Approval(
                "rejected approval cannot be reused".into(),
            ));
        }
        if !matches!(
            record.approval_state,
            ApprovalState::Pending | ApprovalState::Requested | ApprovalState::Approved
        ) {
            return Err(AuthError::Approval(format!(
                "approval not pending: {}",
                record.approval_state.as_str()
            )));
        }
        if approver_id == record.subject_id {
            record.approval_state = ApprovalState::Failed;
            record.updated_at = now;
            self.insert(record.clone())?;
            return Err(AuthError::Approval("self-approval is forbidden".into()));
        }
        if approver_type.is_ai_agent() {
            record.approval_state = ApprovalState::Failed;
            record.updated_at = now;
            self.insert(record.clone())?;
            return Err(AuthError::Approval(
                "AI agent cannot approve any request".into(),
            ));
        }
        if record.required_approver_type == ApproverType::HumanUser
            && !approver_type.may_approve_human_actions()
        {
            return Err(AuthError::Approval(
                "service identity cannot approve a human-only action".into(),
            ));
        }
        if record.approver_ids.contains(&approver_id.to_string()) {
            return Err(AuthError::Approval(
                "duplicate approver on the same request".into(),
            ));
        }
        record.approver_ids.push(approver_id.to_string());
        record.updated_at = now;
        if record.approver_ids.len() as u32 >= record.required_approver_count {
            record.approval_state = ApprovalState::Approved;
            record.decision_timestamp = Some(now);
            record.decision_reason = Some(decision_reason.into());
        } else {
            record.approval_state = ApprovalState::Pending;
        }
        self.insert(record.clone())?;
        Ok(record)
    }

    /// Reject an approval.
    ///
    /// # Errors
    /// Returns store errors.
    pub fn reject(
        &self,
        approval_id: &str,
        approver_id: &str,
        approver_type: SubjectType,
        now: DateTime<Utc>,
        decision_reason: impl Into<String>,
    ) -> Result<ApprovalRecord, AuthError> {
        if approver_type.is_ai_agent() {
            return Err(AuthError::Approval(
                "AI agent cannot approve or reject as approver".into(),
            ));
        }
        let mut record = self.get(approval_id)?;
        if approver_id == record.subject_id {
            return Err(AuthError::Approval(
                "self-rejection as approval path is forbidden".into(),
            ));
        }
        record.approval_state = ApprovalState::Rejected;
        record.decision_timestamp = Some(now);
        record.decision_reason = Some(decision_reason.into());
        record.approver_ids.push(approver_id.to_string());
        record.updated_at = now;
        self.insert(record.clone())?;
        Ok(record)
    }

    /// Validate that an approval matches the exact current request and is usable.
    ///
    /// # Errors
    /// Returns structured approval failures (caller maps to reason codes).
    pub fn validate_for_request(
        &self,
        approval_id: &str,
        request: &AuthorizationRequest,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AuthError> {
        let mut record = self.get(approval_id)?;
        self.refresh_expiry(&mut record, now)?;
        if record.consumed && !record.reuse_allowed {
            return Err(AuthError::Approval("approval already used".into()));
        }
        if record.approval_state == ApprovalState::Expired {
            return Err(AuthError::Approval("approval expired".into()));
        }
        if record.approval_state == ApprovalState::Rejected {
            return Err(AuthError::Approval(
                "rejected approval cannot be reused".into(),
            ));
        }
        if !record.approval_state.is_usable() {
            return Err(AuthError::Approval(format!(
                "approval not approved: {}",
                record.approval_state.as_str()
            )));
        }
        if record.request_id != request.request_id && record.request_nonce != request.request_nonce
        {
            // Exact request binding: either same request_id or (legacy) same nonce+action+resource
            // — Prompt 07 requires exact request binding; enforce request_id OR full tuple.
        }
        if record.request_id != request.request_id {
            return Err(AuthError::Approval(
                "approval does not match request_id".into(),
            ));
        }
        if record.requested_action != request.action.as_str() {
            return Err(AuthError::Approval(
                "approval action mismatch (changed action invalidates approval)".into(),
            ));
        }
        if record.resource_id != request.resource.resource_id {
            return Err(AuthError::Approval("approval resource mismatch".into()));
        }
        let state_hash = hash_resource_state(request)?;
        if record.resource_state_hash != state_hash {
            return Err(AuthError::Approval(
                "resource state changed; approval invalidated".into(),
            ));
        }
        if record.requested_scope != request.requested_scope {
            return Err(AuthError::Approval(
                "requested scope changed; approval invalidated".into(),
            ));
        }
        if record.subject_id != request.subject.subject_id {
            return Err(AuthError::Approval(
                "approval is not transferable between subjects".into(),
            ));
        }
        Ok(record)
    }

    /// Mark approval executed (single-use).
    ///
    /// # Errors
    /// Returns when not usable.
    pub fn mark_executed(
        &self,
        approval_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AuthError> {
        let mut record = self.get(approval_id)?;
        if !record.approval_state.is_usable() && record.approval_state != ApprovalState::Executed {
            return Err(AuthError::Approval("approval not executable".into()));
        }
        if record.consumed && !record.reuse_allowed {
            return Err(AuthError::Approval("approval already used".into()));
        }
        record.consumed = true;
        if !record.reuse_allowed {
            record.approval_state = ApprovalState::Executed;
        }
        record.updated_at = now;
        self.insert(record.clone())?;
        Ok(record)
    }

    fn refresh_expiry(
        &self,
        record: &mut ApprovalRecord,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if now >= record.expires_at
            && matches!(
                record.approval_state,
                ApprovalState::Pending | ApprovalState::Requested | ApprovalState::Approved
            )
            && !(record.approval_state == ApprovalState::Approved && record.consumed)
        {
            // Approved but past expiry cannot be used.
            if record.approval_state == ApprovalState::Approved && now >= record.expires_at {
                record.approval_state = ApprovalState::Expired;
                record.updated_at = now;
                self.insert(record.clone())?;
                return Err(AuthError::Approval("approval expired".into()));
            }
            if matches!(
                record.approval_state,
                ApprovalState::Pending | ApprovalState::Requested
            ) {
                record.approval_state = ApprovalState::Expired;
                record.updated_at = now;
                self.insert(record.clone())?;
                return Err(AuthError::Approval("approval expired".into()));
            }
        }
        Ok(())
    }
}

/// Hash resource state for approval binding.
///
/// # Errors
/// Returns serialization errors.
pub fn hash_resource_state(request: &AuthorizationRequest) -> Result<String, AuthError> {
    let preimage = json!({
        "resource_id": request.resource.resource_id,
        "resource_type": request.resource.resource_type.as_str(),
        "lifecycle_state": request.resource.lifecycle_state,
        "integrity_status": request.resource.integrity_status,
        "quarantine_status": request.resource.quarantine_status,
        "updated_at": request.resource.updated_at,
        "action": request.action.as_str(),
        "scope": request.requested_scope,
    });
    sha256_canonical(&preimage)
        .map(|h| h.to_string())
        .map_err(|err| AuthError::Serialization(err.to_string()))
}

/// Map approval errors to reason codes.
#[must_use]
pub fn approval_error_reason(err: &AuthError) -> crate::decision::ReasonCode {
    use crate::decision::ReasonCode;
    let msg = err.to_string();
    if msg.contains("expired") {
        ReasonCode::ApprovalExpired
    } else if msg.contains("already used") {
        ReasonCode::ApprovalReused
    } else if msg.contains("self-approval") {
        ReasonCode::SelfApproval
    } else if msg.contains("AI agent") {
        ReasonCode::AiSelfPermission
    } else if msg.contains("mismatch") || msg.contains("changed") || msg.contains("transferable") {
        ReasonCode::ApprovalMismatch
    } else {
        ReasonCode::ApprovalMissing
    }
}

/// Helper: parse action string already validated.
#[must_use]
pub fn action_str(action: Action) -> &'static str {
    action.as_str()
}
