//! Lifecycle transition tables and enforcement.

use crate::error::DomainError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Recorded lifecycle transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleTransition {
    /// Previous state.
    pub from: String,
    /// New state.
    pub to: String,
    /// Transition timestamp.
    pub at: DateTime<Utc>,
    /// Actor or job responsible.
    pub actor: String,
    /// Optional reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn allow(table: &[(&str, &[&str])], from: &str, to: &str) -> bool {
    table
        .iter()
        .find(|(state, _)| *state == from)
        .is_some_and(|(_, next)| next.contains(&to))
}

macro_rules! transition_fn {
    ($name:ident, $entity:literal, $table:expr) => {
        /// Validate a lifecycle transition.
        ///
        /// # Errors
        /// Returns [`DomainError::InvalidTransition`] when disallowed.
        pub fn $name(from: &str, to: &str) -> Result<(), DomainError> {
            if allow($table, from, to) {
                Ok(())
            } else {
                Err(DomainError::InvalidTransition {
                    entity: $entity,
                    from: from.to_string(),
                    to: to.to_string(),
                })
            }
        }
    };
}

const ARTIFACT: &[(&str, &[&str])] = &[
    ("imported", &["validated"]),
    ("validated", &["quarantined", "sealed"]),
    ("quarantined", &["rejected"]),
    ("sealed", &["archived"]),
    ("rejected", &[]),
    ("archived", &[]),
];
const EVIDENCE: &[(&str, &[&str])] = &[
    ("observed", &["reviewed", "rejected"]),
    ("reviewed", &["sealed"]),
    ("sealed", &["archived"]),
    ("rejected", &[]),
    ("archived", &[]),
];
const DETECTION: &[(&str, &[&str])] = &[
    ("new", &["triaged"]),
    ("triaged", &["confirmed", "false_positive"]),
    ("confirmed", &["dismissed"]),
    ("false_positive", &["archived"]),
    ("dismissed", &["archived"]),
    ("archived", &[]),
];
const TIMELINE: &[(&str, &[&str])] = &[
    ("recorded", &["reviewed"]),
    ("reviewed", &["published"]),
    ("published", &["archived"]),
    ("archived", &[]),
];
const CASE: &[(&str, &[&str])] = &[
    ("draft", &["open"]),
    ("open", &["triage"]),
    ("triage", &["investigating"]),
    ("investigating", &["review"]),
    ("review", &["closed"]),
    ("closed", &["archived"]),
    ("archived", &[]),
];
const DEVICE: &[(&str, &[&str])] = &[
    ("unknown", &["unverified"]),
    ("unverified", &["verified"]),
    ("verified", &["quarantined", "revoked"]),
    ("quarantined", &["verified"]),
    ("revoked", &["retired"]),
    ("retired", &[]),
];
const UPDATE: &[(&str, &[&str])] = &[
    ("draft", &["built"]),
    ("built", &["signed"]),
    ("signed", &["verified"]),
    ("verified", &["staged", "rejected", "revoked"]),
    ("staged", &["installing", "revoked"]),
    ("installing", &["healthy", "failed"]),
    ("healthy", &["revoked"]),
    ("failed", &["rolled_back", "revoked"]),
    ("rolled_back", &["revoked"]),
    ("rejected", &["revoked"]),
    ("revoked", &[]),
];
const JOB: &[(&str, &[&str])] = &[
    ("queued", &["running"]),
    (
        "running",
        &["succeeded", "failed", "cancelled", "timed_out"],
    ),
    ("blocked", &["queued"]),
    ("succeeded", &[]),
    ("failed", &[]),
    ("cancelled", &[]),
    ("timed_out", &[]),
];
const POLICY: &[(&str, &[&str])] = &[
    ("draft", &["active"]),
    ("active", &["suspended", "expired", "revoked"]),
    ("suspended", &["active", "revoked"]),
    ("expired", &["archived"]),
    ("revoked", &["archived"]),
    ("archived", &[]),
];

transition_fn!(assert_artifact_transition, "artifact", ARTIFACT);
transition_fn!(assert_evidence_transition, "evidence", EVIDENCE);
transition_fn!(assert_detection_transition, "detection", DETECTION);
transition_fn!(assert_timeline_transition, "timeline_event", TIMELINE);
transition_fn!(assert_case_transition, "case", CASE);
transition_fn!(assert_device_transition, "device", DEVICE);
transition_fn!(assert_update_transition, "update", UPDATE);
transition_fn!(assert_job_transition, "job", JOB);
transition_fn!(assert_policy_transition, "policy", POLICY);

/// Build a transition audit record after a successful validation.
#[must_use]
pub fn record_transition(
    from: impl Into<String>,
    to: impl Into<String>,
    actor: impl Into<String>,
    reason: Option<String>,
) -> LifecycleTransition {
    LifecycleTransition {
        from: from.into(),
        to: to.into(),
        at: Utc::now(),
        actor: actor.into(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_transitions() {
        assert_artifact_transition("imported", "validated").unwrap();
        assert_artifact_transition("validated", "sealed").unwrap();
        assert!(assert_artifact_transition("imported", "sealed").is_err());
    }

    #[test]
    fn evidence_transitions() {
        assert_evidence_transition("observed", "reviewed").unwrap();
        assert_evidence_transition("reviewed", "sealed").unwrap();
        assert!(assert_evidence_transition("sealed", "observed").is_err());
        assert!(assert_evidence_transition("observed", "sealed").is_err());
    }

    #[test]
    fn remaining_entity_happy_paths() {
        assert_detection_transition("new", "triaged").unwrap();
        assert_case_transition("draft", "open").unwrap();
        assert_job_transition("queued", "running").unwrap();
        assert_policy_transition("draft", "active").unwrap();
        assert_update_transition("draft", "built").unwrap();
        assert_device_transition("unknown", "unverified").unwrap();
        assert_timeline_transition("recorded", "reviewed").unwrap();
        assert!(assert_job_transition("queued", "succeeded").is_err());
        assert!(assert_policy_transition("draft", "expired").is_err());
    }
}
