//! Audit event recording for domain operations.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, PoisonError};

use crate::ids::EntityId;

/// Audit outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    /// Allowed.
    Allowed,
    /// Denied.
    Denied,
    /// Error.
    Error,
}

/// Audit metadata for security-sensitive operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    /// Actor identity.
    pub actor_id: String,
    /// Action name.
    pub action: String,
    /// When the action occurred.
    pub occurred_at: DateTime<Utc>,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Optional reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional related job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<EntityId>,
    /// Optional correlation id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
}

/// In-memory audit sink used by domain services and tests.
#[derive(Debug, Default, Clone)]
pub struct AuditLog {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl AuditLog {
    /// Create an empty audit log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an event.
    pub fn record(&self, event: AuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
    }

    /// Snapshot events.
    #[must_use]
    pub fn events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_denied_event() {
        let log = AuditLog::new();
        log.record(AuditEvent {
            actor_id: "analyst-1".into(),
            action: "evidence.mutate".into(),
            occurred_at: Utc::now(),
            outcome: AuditOutcome::Denied,
            reason: Some("sealed".into()),
            job_id: None,
            correlation_id: None,
        });
        let events = log.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, AuditOutcome::Denied);
    }
}
