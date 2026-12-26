//! Human-approval workflow for high-impact authorization.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Duration, Utc};
use hideeyesaw_domain::{sha256_canonical, EntityId, SchemaVersion};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::action::Action;
use crate::database::{self, store_error};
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
    /// Schema version.
    pub schema_version: SchemaVersion,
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
    /// Resource type string.
    pub resource_type: String,
    /// Case the resource belongs to, which limits who may decide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_reference: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_timestamp: Option<DateTime<Utc>>,
    /// Decision reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

/// Server-side approval store, in memory or in the authorization database.
#[derive(Debug, Default, Clone)]
pub struct ApprovalStore {
    inner: Arc<Mutex<Backend>>,
}

#[derive(Debug)]
enum Backend {
    Memory(HashMap<String, ApprovalRecord>),
    Database(Connection),
}

impl Default for Backend {
    fn default() -> Self {
        Self::Memory(HashMap::new())
    }
}

fn not_found(approval_id: &str) -> AuthError {
    AuthError::Approval(format!("approval not found: {approval_id}"))
}

fn save(conn: &Connection, record: &ApprovalRecord) -> Result<(), AuthError> {
    let payload =
        serde_json::to_string(record).map_err(|err| AuthError::Serialization(err.to_string()))?;
    conn.execute(
        "INSERT INTO approvals (approval_id, payload) VALUES (?1, ?2)
         ON CONFLICT(approval_id) DO UPDATE SET payload = excluded.payload",
        params![record.approval_id, payload],
    )
    .map_err(store_error)?;
    Ok(())
}

fn read(conn: &Connection, approval_id: &str) -> Result<ApprovalRecord, AuthError> {
    let payload: Option<String> = conn
        .query_row(
            "SELECT payload FROM approvals WHERE approval_id = ?1",
            params![approval_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(store_error)?;
    let payload = payload.ok_or_else(|| not_found(approval_id))?;
    serde_json::from_str(&payload).map_err(|err| AuthError::Serialization(err.to_string()))
}

impl ApprovalStore {
    /// Create an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Open or create approvals in the authorization database.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(path: &Path) -> Result<Self, AuthError> {
        let conn = database::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY NOT NULL,
                payload TEXT NOT NULL
            );",
        )
        .map_err(store_error)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Backend::Database(conn))),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Backend>, AuthError> {
        self.inner
            .lock()
            .map_err(|_| AuthError::Approval("approval store lock poisoned".into()))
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
            schema_version: SchemaVersion::v1(),
            approval_id: EntityId::new_v7().to_string(),
            request_id: request.request_id.clone(),
            subject_id: request.subject.subject_id.clone(),
            requested_action: request.action.as_str().to_string(),
            resource_id: request.resource.resource_id.clone(),
            resource_type: request.resource.resource_type.as_str().to_string(),
            case_reference: request.resource.case_reference.clone(),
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
        match &mut *self.lock()? {
            Backend::Memory(records) => {
                records.insert(record.approval_id.clone(), record);
                Ok(())
            }
            Backend::Database(conn) => save(conn, &record),
        }
    }

    /// Fetch by id.
    ///
    /// # Errors
    /// Returns when missing or lock poisoned.
    pub fn get(&self, approval_id: &str) -> Result<ApprovalRecord, AuthError> {
        match &*self.lock()? {
            Backend::Memory(records) => records
                .get(approval_id)
                .cloned()
                .ok_or_else(|| not_found(approval_id)),
            Backend::Database(conn) => read(conn, approval_id),
        }
    }

    /// Run `apply` on a record while holding the store lock. State changes made
    /// before an error are kept, so a failed attempt can close the request.
    fn update<T>(
        &self,
        approval_id: &str,
        now: DateTime<Utc>,
        apply: impl FnOnce(&mut ApprovalRecord) -> Result<T, AuthError>,
    ) -> Result<T, AuthError> {
        let guarded = |record: &mut ApprovalRecord| {
            if now >= record.expires_at && record.is_open() {
                record.approval_state = ApprovalState::Expired;
                record.updated_at = now;
            }
            if record.approval_state == ApprovalState::Expired {
                return Err(AuthError::Approval("approval expired".into()));
            }
            apply(record)
        };
        match &mut *self.lock()? {
            Backend::Memory(records) => guarded(
                records
                    .get_mut(approval_id)
                    .ok_or_else(|| not_found(approval_id))?,
            ),
            Backend::Database(conn) => {
                let tx = database::write_tx(conn)?;
                let mut record = read(&tx, approval_id)?;
                let outcome = guarded(&mut record);
                save(&tx, &record)?;
                tx.commit().map_err(store_error)?;
                outcome
            }
        }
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
        self.update(approval_id, now, |record| {
            record.check_approver(approver_id, approver_type, now)?;
            if record.approver_ids.iter().any(|id| id == approver_id) {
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
            }
            Ok(record.clone())
        })
    }

    /// Reject an approval request.
    ///
    /// # Errors
    /// Fail closed on the same approver rules as [`Self::approve`].
    pub fn reject(
        &self,
        approval_id: &str,
        approver_id: &str,
        approver_type: SubjectType,
        now: DateTime<Utc>,
        decision_reason: impl Into<String>,
    ) -> Result<ApprovalRecord, AuthError> {
        self.update(approval_id, now, |record| {
            record.check_approver(approver_id, approver_type, now)?;
            record.approval_state = ApprovalState::Rejected;
            record.decision_timestamp = Some(now);
            record.decision_reason = Some(decision_reason.into());
            record.approver_ids.push(approver_id.to_string());
            record.updated_at = now;
            Ok(record.clone())
        })
    }

    /// Cancel an open approval request. Only its requester may cancel it.
    ///
    /// # Errors
    /// Returns when the caller is not the requester or the request is closed.
    pub fn cancel(
        &self,
        approval_id: &str,
        requester_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AuthError> {
        self.update(approval_id, now, |record| {
            if record.subject_id != requester_id {
                return Err(AuthError::Approval(
                    "only the requester can cancel an approval request".into(),
                ));
            }
            if !record.is_open() {
                return Err(record.not_pending());
            }
            record.approval_state = ApprovalState::Cancelled;
            record.updated_at = now;
            Ok(record.clone())
        })
    }

    /// Check that an approval is usable for exactly this request.
    ///
    /// # Errors
    /// Returns structured approval failures (caller maps to reason codes).
    pub fn validate_for_request(
        &self,
        approval_id: &str,
        request: &AuthorizationRequest,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AuthError> {
        self.update(approval_id, now, |record| {
            record.check_binding(request)?;
            Ok(record.clone())
        })
    }

    /// Validate and consume an approval as one step.
    ///
    /// # Errors
    /// Returns structured approval failures, including prior use.
    pub fn consume_for_request(
        &self,
        approval_id: &str,
        request: &AuthorizationRequest,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord, AuthError> {
        self.update(approval_id, now, |record| {
            record.check_binding(request)?;
            record.consumed = true;
            if !record.reuse_allowed {
                record.approval_state = ApprovalState::Executed;
            }
            record.updated_at = now;
            Ok(record.clone())
        })
    }
}

impl ApprovalRecord {
    const fn is_open(&self) -> bool {
        matches!(
            self.approval_state,
            ApprovalState::Pending | ApprovalState::Requested | ApprovalState::Approved
        )
    }

    fn not_pending(&self) -> AuthError {
        AuthError::Approval(format!(
            "approval not pending: {}",
            self.approval_state.as_str()
        ))
    }

    fn check_approver(
        &mut self,
        approver_id: &str,
        approver_type: SubjectType,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if self.approval_state == ApprovalState::Rejected {
            return Err(AuthError::Approval(
                "rejected approval cannot be reused".into(),
            ));
        }
        if !matches!(
            self.approval_state,
            ApprovalState::Pending | ApprovalState::Requested
        ) {
            return Err(self.not_pending());
        }
        let forbidden = if approver_id == self.subject_id {
            Some("self-approval is forbidden")
        } else if approver_type.is_ai_agent() {
            Some("AI agent cannot approve any request")
        } else {
            None
        };
        if let Some(message) = forbidden {
            self.approval_state = ApprovalState::Failed;
            self.updated_at = now;
            return Err(AuthError::Approval(message.into()));
        }
        if self.required_approver_type == ApproverType::HumanUser
            && !approver_type.may_approve_human_actions()
        {
            return Err(AuthError::Approval(
                "service identity cannot approve a human-only action".into(),
            ));
        }
        Ok(())
    }

    fn check_binding(&self, request: &AuthorizationRequest) -> Result<(), AuthError> {
        let fail = |message: &str| Err(AuthError::Approval(message.into()));
        if self.consumed && !self.reuse_allowed {
            return fail("approval already used");
        }
        if self.approval_state == ApprovalState::Rejected {
            return fail("rejected approval cannot be reused");
        }
        if !self.approval_state.is_usable() {
            return fail("approval not approved");
        }
        if self.request_id != request.request_id {
            return fail("approval request mismatch");
        }
        if self.subject_id != request.subject.subject_id {
            return fail("approval is not transferable between subjects");
        }
        if self.requested_action != request.action.as_str() {
            return fail("approval action mismatch");
        }
        if self.resource_id != request.resource.resource_id {
            return fail("approval resource mismatch");
        }
        if self.requested_scope != request.requested_scope {
            return fail("requested scope changed; approval invalidated");
        }
        if self.resource_state_hash != hash_resource_state(request)? {
            return fail("resource state changed; approval invalidated");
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
