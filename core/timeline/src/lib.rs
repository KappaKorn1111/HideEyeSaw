//! Chronological event normalization and deterministic sorting/correlation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Timeline processing errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TimelineError {
    /// Required field missing.
    #[error("missing timeline field: {0}")]
    MissingField(&'static str),
    /// Timestamp could not be normalized.
    #[error("invalid timestamp: {0}")]
    InvalidTimestamp(String),
}

/// Normalized timeline event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    /// Event identifier.
    pub event_id: String,
    /// Normalized UTC timestamp.
    pub occurred_at: DateTime<Utc>,
    /// Event category (intake, detection, analyst, update, system).
    pub category: String,
    /// Linked evidence identifiers.
    pub evidence_ids: Vec<String>,
    /// Short factual summary.
    pub summary: String,
    /// Optional correlation key (host, device, case).
    pub correlation_key: Option<String>,
}

/// Raw event prior to normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawTimelineInput {
    /// Event identifier.
    pub event_id: String,
    /// Timestamp as RFC3339 string.
    pub occurred_at: String,
    /// Event category.
    pub category: String,
    /// Linked evidence identifiers.
    pub evidence_ids: Vec<String>,
    /// Summary text.
    pub summary: String,
    /// Optional correlation key.
    pub correlation_key: Option<String>,
}

impl RawTimelineInput {
    /// Normalize a raw event into a [`TimelineEvent`].
    ///
    /// # Errors
    /// Returns [`TimelineError`] when fields are missing or timestamps invalid.
    pub fn normalize(self) -> Result<TimelineEvent, TimelineError> {
        if self.event_id.trim().is_empty() {
            return Err(TimelineError::MissingField("event_id"));
        }
        if self.category.trim().is_empty() {
            return Err(TimelineError::MissingField("category"));
        }
        if self.summary.trim().is_empty() {
            return Err(TimelineError::MissingField("summary"));
        }
        let occurred_at = DateTime::parse_from_rfc3339(self.occurred_at.trim())
            .map_err(|err| TimelineError::InvalidTimestamp(err.to_string()))?
            .with_timezone(&Utc);
        Ok(TimelineEvent {
            event_id: self.event_id,
            occurred_at,
            category: self.category,
            evidence_ids: self.evidence_ids,
            summary: self.summary,
            correlation_key: self.correlation_key,
        })
    }
}

/// Sort events deterministically: timestamp ascending, then event_id ascending.
#[must_use]
pub fn sort_deterministically(mut events: Vec<TimelineEvent>) -> Vec<TimelineEvent> {
    events.sort_by(|left, right| {
        left.occurred_at
            .cmp(&right.occurred_at)
            .then_with(|| left.event_id.cmp(&right.event_id))
    });
    events
}

/// Correlate events that share a correlation key, returning groups keyed by that value.
#[must_use]
pub fn correlate_by_key(events: &[TimelineEvent]) -> Vec<(String, Vec<TimelineEvent>)> {
    let mut keys: Vec<String> = events
        .iter()
        .filter_map(|event| event.correlation_key.clone())
        .collect();
    keys.sort();
    keys.dedup();

    keys.into_iter()
        .map(|key| {
            let group: Vec<TimelineEvent> = events
                .iter()
                .filter(|event| event.correlation_key.as_deref() == Some(key.as_str()))
                .cloned()
                .collect();
            (key, sort_deterministically(group))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(id: &str, ts: &str, key: Option<&str>) -> RawTimelineInput {
        RawTimelineInput {
            event_id: id.into(),
            occurred_at: ts.into(),
            category: "detection".into(),
            evidence_ids: vec!["ev-1".into()],
            summary: format!("event {id}"),
            correlation_key: key.map(str::to_string),
        }
    }

    #[test]
    fn normalizes_and_sorts_deterministically() {
        let events = vec![
            raw("b", "2024-01-02T00:00:00Z", Some("host-a"))
                .normalize()
                .unwrap(),
            raw("a", "2024-01-01T00:00:00Z", Some("host-a"))
                .normalize()
                .unwrap(),
            raw("c", "2024-01-01T00:00:00Z", Some("host-b"))
                .normalize()
                .unwrap(),
        ];
        let sorted = sort_deterministically(events);
        assert_eq!(
            sorted
                .iter()
                .map(|e| e.event_id.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "c", "b"]
        );
    }

    #[test]
    fn correlates_by_key() {
        let events = sort_deterministically(vec![
            raw("1", "2024-01-01T00:00:00Z", Some("device-1"))
                .normalize()
                .unwrap(),
            raw("2", "2024-01-02T00:00:00Z", Some("device-1"))
                .normalize()
                .unwrap(),
            raw("3", "2024-01-01T12:00:00Z", Some("device-2"))
                .normalize()
                .unwrap(),
        ]);
        let groups = correlate_by_key(&events);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0, "device-1");
        assert_eq!(groups[0].1.len(), 2);
    }

    #[test]
    fn rejects_invalid_timestamp() {
        let err = raw("x", "not-a-timestamp", None)
            .normalize()
            .expect_err("bad timestamp must fail");
        assert!(matches!(err, TimelineError::InvalidTimestamp(_)));
    }
}
