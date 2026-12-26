//! Append-only, hash-chained policy decision log.

use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use hideeyesaw_domain::{sha256_canonical, EntityId, SCHEMA_VERSION};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::database;
use crate::decision::{AuthorizationDecision, DecisionEffect};
use crate::error::AuthError;
use crate::request::AuthorizationRequest;
use crate::subject::{IdentityStatus, SubjectType};

/// Enforcement point that produced the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementPoint {
    /// Operator console.
    Console,
    /// HTTP/API surface.
    Api,
    /// CLI.
    Cli,
    /// Background job.
    BackgroundJob,
    /// Scheduled job.
    ScheduledJob,
    /// Service-to-service.
    Service,
    /// AI agent path.
    AiAgent,
    /// Database-facing application service.
    DatabaseService,
    /// Update workflow.
    UpdateWorkflow,
    /// Evidence vault.
    Vault,
    /// Artifact intake.
    Intake,
    /// Policy engine internal / simulation.
    PolicyEngine,
}

impl EnforcementPoint {
    /// Schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Console => "console",
            Self::Api => "api",
            Self::Cli => "cli",
            Self::BackgroundJob => "background_job",
            Self::ScheduledJob => "scheduled_job",
            Self::Service => "service",
            Self::AiAgent => "ai_agent",
            Self::DatabaseService => "database_service",
            Self::UpdateWorkflow => "update_workflow",
            Self::Vault => "vault",
            Self::Intake => "intake",
            Self::PolicyEngine => "policy_engine",
        }
    }
}

/// One append-only decision log record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionLogRecord {
    /// Decision id.
    pub decision_id: String,
    /// Request id.
    pub request_id: String,
    /// Correlation id.
    pub correlation_id: String,
    /// Subject id.
    pub subject_id: String,
    /// Subject type.
    pub subject_type: String,
    /// Action string.
    pub action: String,
    /// Resource id.
    pub resource_id: String,
    /// Resource type.
    pub resource_type: String,
    /// Decision effect.
    pub decision: DecisionEffect,
    /// Reason code.
    pub reason_code: String,
    /// Matched policy ids.
    pub matched_policy_ids: Vec<String>,
    /// Policy versions.
    pub policy_versions: Vec<String>,
    /// Approval id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Requested scope.
    pub requested_scope: Vec<String>,
    /// Evaluated at (UTC).
    pub evaluated_at: DateTime<Utc>,
    /// Evaluation duration microseconds.
    pub evaluation_duration_us: u64,
    /// Enforcement point.
    pub enforcement_point: String,
    /// Failure code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    /// Redacted context summary.
    pub redacted_context_summary: String,
    /// Previous log hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_log_hash: Option<String>,
    /// This record hash.
    pub decision_log_hash: String,
    /// Schema version.
    pub schema_version: String,
}

/// Request fields written to a decision record.
#[derive(Debug, Clone, Copy)]
pub struct LoggedRequest<'a> {
    /// Correlation id.
    pub correlation_id: &'a str,
    /// Subject id as named by the caller.
    pub subject_id: &'a str,
    /// Subject type, or `unknown`.
    pub subject_type: &'a str,
    /// Action string, registered or not.
    pub action: &'a str,
    /// Resource type, or `unknown`.
    pub resource_type: &'a str,
    /// Resource id.
    pub resource_id: &'a str,
    /// Requested scope.
    pub requested_scope: &'a [String],
}

/// Limit caller-controlled text; an empty value stays visible as `unknown`.
fn bounded(value: &str, max: usize) -> String {
    if value.trim().is_empty() {
        return "unknown".into();
    }
    value.chars().take(max).collect()
}

/// Query filter for decision logs.
#[derive(Debug, Clone, Default)]
pub struct DecisionQuery {
    /// Filter by subject id.
    pub subject_id: Option<String>,
    /// Filter by action.
    pub action: Option<String>,
    /// Filter by resource id.
    pub resource_id: Option<String>,
    /// Maximum records.
    pub limit: usize,
}

/// Append-only decision log (memory and/or SQLite).
#[derive(Clone)]
pub struct DecisionLog {
    inner: Arc<Mutex<DecisionLogInner>>,
}

struct DecisionLogInner {
    /// Used only when there is no connection; otherwise the database is read.
    records: Vec<DecisionLogRecord>,
    conn: Option<Connection>,
    archived: HashMap<String, Vec<DecisionLogRecord>>,
    nonces: HashSet<(String, String)>,
}

impl DecisionLogInner {
    fn load(&self) -> Result<Vec<DecisionLogRecord>, AuthError> {
        let Some(conn) = &self.conn else {
            return Ok(self.records.clone());
        };
        let mut stmt = conn
            .prepare("SELECT payload FROM decision_log ORDER BY seq ASC")
            .map_err(log_error)?;
        let payloads = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(log_error)?;
        payloads
            .map(|payload| serde_json::from_str(&payload.map_err(log_error)?).map_err(log_error))
            .collect()
    }
}

fn log_error(err: impl std::fmt::Display) -> AuthError {
    AuthError::DecisionLog(err.to_string())
}

impl DecisionLog {
    /// In-memory decision log.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(DecisionLogInner {
                records: Vec::new(),
                conn: None,
                archived: HashMap::new(),
                nonces: HashSet::new(),
            })),
        }
    }

    /// Open or create a SQLite-backed decision log (append-only triggers).
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open_sqlite(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let conn = database::open(path.as_ref())?;
        conn.execute_batch(
            r"
            CREATE TABLE IF NOT EXISTS decision_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                decision_id TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                decision_log_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS used_nonces (
                subject_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                PRIMARY KEY (subject_id, nonce)
            );
            CREATE TABLE IF NOT EXISTS decision_log_archive (
                label TEXT PRIMARY KEY NOT NULL,
                archived_at TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS decision_log_archive_no_update
            BEFORE UPDATE ON decision_log_archive
            BEGIN
                SELECT RAISE(ABORT, 'decision log archive is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS decision_log_archive_no_delete
            BEFORE DELETE ON decision_log_archive
            BEGIN
                SELECT RAISE(ABORT, 'decision log archive is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS decision_log_no_update
            BEFORE UPDATE ON decision_log
            BEGIN
                SELECT RAISE(ABORT, 'decision log is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS decision_log_no_delete
            BEFORE DELETE ON decision_log
            BEGIN
                SELECT RAISE(ABORT, 'decision log is append-only');
            END;
            ",
        )
        .map_err(|err| AuthError::DecisionLog(err.to_string()))?;
        let log = Self {
            inner: Arc::new(Mutex::new(DecisionLogInner {
                records: Vec::new(),
                conn: Some(conn),
                archived: HashMap::new(),
                nonces: HashSet::new(),
            })),
        };
        if !log.validate_decision_log()? {
            return Err(AuthError::DecisionLog(
                "existing decision log failed integrity validation".into(),
            ));
        }
        Ok(log)
    }

    /// Claim a request nonce for a subject. Returns false if it was used before.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn claim_nonce(&self, subject_id: &str, nonce: &str) -> Result<bool, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        if let Some(conn) = &guard.conn {
            let inserted = conn
                .execute(
                    "INSERT OR IGNORE INTO used_nonces (subject_id, nonce) VALUES (?1, ?2)",
                    params![subject_id, nonce],
                )
                .map_err(log_error)?;
            return Ok(inserted == 1);
        }
        Ok(guard
            .nonces
            .insert((subject_id.to_string(), nonce.to_string())))
    }

    /// Record a decision (always, including denies and errors).
    ///
    /// # Errors
    /// Returns persistence / hashing errors.
    pub fn record_decision(
        &self,
        decision: &AuthorizationDecision,
        request: &AuthorizationRequest,
        enforcement_point: EnforcementPoint,
    ) -> Result<DecisionLogRecord, AuthError> {
        let subject = &request.subject;
        let subject_type = if subject.identity_status == IdentityStatus::Unknown {
            "unknown"
        } else {
            subject.subject_type.as_str()
        };
        self.append(
            decision,
            LoggedRequest {
                correlation_id: &request.correlation_id,
                subject_id: &subject.subject_id,
                subject_type,
                action: request.action.as_str(),
                resource_type: request.resource.resource_type.as_str(),
                resource_id: &request.resource.resource_id,
                requested_scope: &request.requested_scope,
            },
            enforcement_point,
        )
    }

    /// Record a decision for a request that may not have resolved to known types.
    ///
    /// # Errors
    /// Returns persistence / hashing errors.
    pub fn append(
        &self,
        decision: &AuthorizationDecision,
        request: LoggedRequest<'_>,
        enforcement_point: EnforcementPoint,
    ) -> Result<DecisionLogRecord, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        let mut record = DecisionLogRecord {
            decision_id: decision.decision_id.clone(),
            request_id: decision.request_id.clone(),
            correlation_id: bounded(request.correlation_id, 128),
            subject_id: bounded(request.subject_id, 256),
            subject_type: request.subject_type.to_string(),
            action: bounded(request.action, 256),
            resource_id: bounded(request.resource_id, 256),
            resource_type: request.resource_type.to_string(),
            decision: decision.effect,
            reason_code: decision.reason_code.as_str().to_string(),
            matched_policy_ids: decision.matched_policy_ids.clone(),
            policy_versions: decision.policy_versions.clone(),
            approval_id: decision.approval_id.clone(),
            requested_scope: request.requested_scope.to_vec(),
            evaluated_at: decision.decision_timestamp,
            evaluation_duration_us: decision.evaluation_duration_us,
            enforcement_point: enforcement_point.as_str().to_string(),
            failure_code: decision.failure_code.clone(),
            redacted_context_summary: redact_summary(&decision.redacted_context_summary),
            previous_log_hash: None,
            decision_log_hash: String::new(),
            schema_version: SCHEMA_VERSION.to_string(),
        };
        if let Some(conn) = guard.conn.as_mut() {
            // Taking the write lock before reading the head keeps the chain
            // linear when several processes share the file.
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(log_error)?;
            record.previous_log_hash = tx
                .query_row(
                    "SELECT decision_log_hash FROM decision_log ORDER BY seq DESC LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(log_error)?;
            record.decision_log_hash = hash_record(&record, record.previous_log_hash.as_deref())?;
            let payload = serde_json::to_string(&record).map_err(log_error)?;
            tx.execute(
                "INSERT INTO decision_log (decision_id, payload, decision_log_hash) VALUES (?1, ?2, ?3)",
                params![record.decision_id, payload, record.decision_log_hash],
            )
            .map_err(log_error)?;
            tx.commit().map_err(log_error)?;
        } else {
            record.previous_log_hash = guard.records.last().map(|r| r.decision_log_hash.clone());
            record.decision_log_hash = hash_record(&record, record.previous_log_hash.as_deref())?;
            guard.records.push(record.clone());
        }
        Ok(record)
    }

    /// Validate hash chain integrity.
    ///
    /// # Errors
    /// Returns when tampering is detected.
    pub fn validate_decision_log(&self) -> Result<bool, AuthError> {
        let report = self.detect_log_tampering()?;
        Ok(report.valid)
    }

    /// Detect tampering / chain breaks.
    ///
    /// # Errors
    /// Returns lock/serialization errors.
    pub fn detect_log_tampering(&self) -> Result<TamperReport, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        let mut previous: Option<String> = None;
        for (idx, record) in guard.load()?.iter().enumerate() {
            if record.previous_log_hash != previous {
                return Ok(TamperReport {
                    valid: false,
                    break_index: Some(idx),
                    message: format!("previous_log_hash mismatch at {idx}"),
                });
            }
            let expected = hash_record(record, previous.as_deref())?;
            if expected != record.decision_log_hash {
                return Ok(TamperReport {
                    valid: false,
                    break_index: Some(idx),
                    message: format!("decision_log_hash mismatch at {idx}"),
                });
            }
            previous = Some(record.decision_log_hash.clone());
        }
        Ok(TamperReport {
            valid: true,
            break_index: None,
            message: "ok".into(),
        })
    }

    /// Query decisions (redacted records).
    ///
    /// # Errors
    /// Returns lock errors.
    pub fn query_decisions(
        &self,
        query: &DecisionQuery,
    ) -> Result<Vec<DecisionLogRecord>, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        let limit = if query.limit == 0 { 100 } else { query.limit };
        let out: Vec<_> = guard
            .load()?
            .iter()
            .rev()
            .filter(|r| {
                query.subject_id.as_ref().is_none_or(|s| s == &r.subject_id)
                    && query.action.as_ref().is_none_or(|a| a == &r.action)
                    && query
                        .resource_id
                        .as_ref()
                        .is_none_or(|id| id == &r.resource_id)
            })
            .take(limit)
            .cloned()
            .collect();
        Ok(out)
    }

    /// Export decision log (authorized callers only — enforce externally).
    ///
    /// # Errors
    /// Returns serialization errors.
    pub fn export_decision_log(&self) -> Result<Value, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        let records = guard.load()?;
        Ok(json!({
            "schema_version": SCHEMA_VERSION,
            "count": records.len(),
            "records": records,
        }))
    }

    /// Archive a snapshot under a label without deleting live records.
    ///
    /// # Errors
    /// Returns lock errors.
    pub fn archive_decision_log(&self, label: impl Into<String>) -> Result<usize, AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        let label = label.into();
        let snapshot = guard.load()?;
        let count = snapshot.len();
        if let Some(conn) = &guard.conn {
            let payload = serde_json::to_string(&snapshot).map_err(log_error)?;
            conn.execute(
                "INSERT INTO decision_log_archive (label, archived_at, payload) VALUES (?1, ?2, ?3)",
                params![label, Utc::now().to_rfc3339(), payload],
            )
            .map_err(log_error)?;
        } else if let Entry::Vacant(slot) = guard.archived.entry(label) {
            slot.insert(snapshot);
        } else {
            return Err(AuthError::DecisionLog(
                "archive label already exists".into(),
            ));
        }
        Ok(count)
    }

    /// Number of records.
    ///
    /// # Errors
    /// Returns lock errors.
    pub fn len(&self) -> Result<usize, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::DecisionLog("lock poisoned".into()))?;
        Ok(guard.load()?.len())
    }

    /// Whether the log has no records.
    ///
    /// # Errors
    /// Returns lock errors.
    pub fn is_empty(&self) -> Result<bool, AuthError> {
        Ok(self.len()? == 0)
    }
}

/// Tamper detection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TamperReport {
    /// Whether the chain is valid.
    pub valid: bool,
    /// First break index.
    pub break_index: Option<usize>,
    /// Message.
    pub message: String,
}

fn hash_record(record: &DecisionLogRecord, previous: Option<&str>) -> Result<String, AuthError> {
    let preimage = json!({
        "decision_id": record.decision_id,
        "request_id": record.request_id,
        "correlation_id": record.correlation_id,
        "subject_id": record.subject_id,
        "subject_type": record.subject_type,
        "action": record.action,
        "resource_id": record.resource_id,
        "resource_type": record.resource_type,
        "decision": record.decision.as_str(),
        "reason_code": record.reason_code,
        "matched_policy_ids": record.matched_policy_ids,
        "policy_versions": record.policy_versions,
        "approval_id": record.approval_id,
        "requested_scope": record.requested_scope,
        "evaluated_at": record.evaluated_at,
        "evaluation_duration_us": record.evaluation_duration_us,
        "enforcement_point": record.enforcement_point,
        "failure_code": record.failure_code,
        "redacted_context_summary": record.redacted_context_summary,
        "previous_log_hash": previous,
        "schema_version": record.schema_version,
    });
    sha256_canonical(&preimage)
        .map(|h| h.to_string())
        .map_err(|err| AuthError::Serialization(err.to_string()))
}

fn redact_summary(summary: &str) -> String {
    let mut out = summary.to_string();
    for needle in ["password", "token", "private_key", "secret", "api_key"] {
        if out.to_ascii_lowercase().contains(needle) {
            out = "[redacted]".into();
            break;
        }
    }
    out.chars().take(512).collect()
}

/// Helper to build a synthetic subject type string.
#[must_use]
pub fn subject_type_str(st: SubjectType) -> &'static str {
    st.as_str()
}

/// Allocate a new decision id.
#[must_use]
pub fn new_decision_id() -> String {
    EntityId::new_v7().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::Action;
    use crate::decision::{AuthorizationDecision, ReasonCode};
    use crate::resource::{ResourceAttributes, ResourceType};
    use crate::subject::{AuthenticationContext, IdentityStatus, Subject, SubjectType};
    use hideeyesaw_domain::SchemaVersion;
    use serde_json::Map;

    fn sample_request() -> AuthorizationRequest {
        AuthorizationRequest {
            schema_version: SchemaVersion::v1(),
            request_id: "req-1".into(),
            subject: Subject {
                subject_id: "u1".into(),
                subject_type: SubjectType::HumanUser,
                identity_status: IdentityStatus::Active,
                attributes: Map::new(),
                authentication_context: AuthenticationContext {
                    authentication_strength: "mfa".into(),
                    session_id: Some("s".into()),
                    authenticated_at: Utc::now(),
                    method: "test".into(),
                },
                authorization_scope: vec![],
                effective_permissions: vec![],
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
            action: Action::EvidenceRead,
            resource: ResourceAttributes {
                resource_id: "e1".into(),
                resource_type: ResourceType::Evidence,
                owner_reference: None,
                classification: None,
                lifecycle_state: "validated".into(),
                case_reference: None,
                device_reference: None,
                provenance_status: None,
                integrity_status: Some("valid".into()),
                quarantine_status: None,
                sensitivity: None,
                created_by: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                attributes: Map::new(),
            },
            environment: crate::request::EnvironmentContext::default(),
            purpose: "read".into(),
            requested_at: Utc::now(),
            request_nonce: "n".into(),
            client_reference: None,
            correlation_id: "corr".into(),
            requested_scope: vec![],
            bypass_attempt: false,
        }
    }

    #[test]
    fn hash_chain_detects_tamper() {
        let log = DecisionLog::in_memory();
        let req = sample_request();
        let decision =
            AuthorizationDecision::denied("d1", "req-1", ReasonCode::NoMatchingPolicy, "deny", 1);
        log.record_decision(&decision, &req, EnforcementPoint::Cli)
            .unwrap();
        assert!(log.validate_decision_log().unwrap());
        {
            let mut guard = log.inner.lock().unwrap();
            guard.records[0].reason_code = "tampered".into();
        }
        let report = log.detect_log_tampering().unwrap();
        assert!(!report.valid);
    }
}
