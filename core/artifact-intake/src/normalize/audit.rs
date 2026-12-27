//! Parser audit events for chain-of-custody visibility.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Kind of parser audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserAuditKind {
    /// Parse started under authorization.
    ParseStarted,
    /// Parse completed (any terminal status).
    ParseCompleted,
    /// A record failed and was counted.
    RecordFailed,
    /// Resource limit reached.
    ResourceLimited,
    /// Integrity mismatch.
    IntegrityMismatch,
    /// Export performed.
    ExportCompleted,
    /// Export refused by policy, or not yet approved.
    ExportDenied,
    /// Export started but could not be completed.
    ExportFailed,
}

impl ParserAuditKind {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParseStarted => "parse_started",
            Self::ParseCompleted => "parse_completed",
            Self::RecordFailed => "record_failed",
            Self::ResourceLimited => "resource_limited",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::ExportCompleted => "export_completed",
            Self::ExportDenied => "export_denied",
            Self::ExportFailed => "export_failed",
        }
    }
}

/// Operator-visible audit event (no secrets, no raw evidence bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserAuditEvent {
    /// Event id.
    pub event_id: String,
    /// Parse request id.
    pub parse_request_id: String,
    /// Source artifact id.
    pub source_artifact_id: String,
    /// Kind.
    pub kind: ParserAuditKind,
    /// Actor id.
    pub actor_id: String,
    /// Short reason.
    pub reason: String,
    /// Non-secret metadata.
    pub metadata: Map<String, Value>,
    /// Timestamp.
    pub created_at: DateTime<Utc>,
}

impl ParserAuditEvent {
    /// Construct an audit event.
    #[must_use]
    pub fn new<'a>(
        parse_request_id: impl Into<String>,
        source_artifact_id: impl Into<String>,
        kind: ParserAuditKind,
        actor_id: impl Into<String>,
        reason: impl Into<String>,
        metadata: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Self {
        Self {
            event_id: uuid::Uuid::now_v7().to_string(),
            parse_request_id: parse_request_id.into(),
            source_artifact_id: source_artifact_id.into(),
            kind,
            actor_id: actor_id.into(),
            reason: reason.into(),
            metadata: metadata
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
            created_at: Utc::now(),
        }
    }
}
