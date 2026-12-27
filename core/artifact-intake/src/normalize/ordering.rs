//! Deterministic ordering for normalized EVTX events.

use super::types::{NormalizedEvent, OffsetStatus};

/// Ordering configuration version.
pub const ORDERING_VERSION: &str = "1.0.0";

/// Sort key components (missing values sort after present values for the same tier).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SortKey {
    artifact: String,
    channel: String,
    has_exact_offset: bool,
    exact_offset: u64,
    has_record_id: bool,
    record_id: String,
    has_timestamp: bool,
    timestamp: String,
    has_event_id: bool,
    event_id: String,
    has_raw_hash: bool,
    raw_hash: String,
    normalized_event_id: String,
}

fn key(event: &NormalizedEvent) -> SortKey {
    let exact = event.offset_status == OffsetStatus::Exact;
    SortKey {
        artifact: event.source_artifact_id.clone(),
        channel: event.channel.clone().unwrap_or_default(),
        has_exact_offset: exact && event.source_offset.is_some(),
        exact_offset: if exact {
            event.source_offset.unwrap_or(u64::MAX)
        } else {
            u64::MAX
        },
        has_record_id: event.record_id.is_some(),
        record_id: event.record_id.as_ref().map_or_else(String::new, value_key),
        has_timestamp: event.time_created.is_some(),
        timestamp: event.time_created.clone().unwrap_or_default(),
        has_event_id: event.event_id.is_some(),
        event_id: event.event_id.as_ref().map_or_else(String::new, value_key),
        has_raw_hash: event.raw_record_hash.is_some(),
        raw_hash: event.raw_record_hash.clone().unwrap_or_default(),
        normalized_event_id: event.normalized_event_id.clone(),
    }
}

fn value_key(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

/// Deterministic record ordering for export and comparison.
///
/// Primary order:
/// 1. source artifact id
/// 2. channel (empty after named channels)
/// 3. exact source offset when available
/// 4. record id when available
/// 5. event timestamp
/// 6. event id
/// 7. raw-record hash
/// 8. normalized_event_id
///
/// Does not mutate original evidence; returns a new vector.
/// `source_order` / `parser_sequence` on each record preserve parser encounter order.
#[must_use]
pub fn sort_normalized_events(mut events: Vec<NormalizedEvent>) -> Vec<NormalizedEvent> {
    events.sort_by_key(key);
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::source::{ReferenceKind, ReferenceStatus, SourceReference};
    use crate::normalize::types::{OffsetStatus, TimestampQuality};
    use chrono::Utc;

    fn event(
        artifact: &str,
        channel: Option<&str>,
        offset: Option<u64>,
        record_id: Option<u64>,
        ts: Option<&str>,
        event_id: Option<u64>,
        hash: Option<&str>,
        nid: &str,
    ) -> NormalizedEvent {
        let offset_status = if offset.is_some() {
            OffsetStatus::Exact
        } else {
            OffsetStatus::Unavailable
        };
        NormalizedEvent {
            normalized_event_id: nid.into(),
            source_artifact_id: artifact.into(),
            schema_version: "1.0.0".into(),
            channel: channel.map(str::to_string),
            provider_name: None,
            provider_guid: None,
            event_id: event_id.map(Into::into),
            event_version: None,
            level: None,
            task: None,
            opcode: None,
            keywords: None,
            record_id: record_id.map(Into::into),
            source_offset: offset,
            source_length: None,
            offset_status,
            offset_unavailable_reason: None,
            time_created: ts.map(str::to_string),
            time_created_filetime: None,
            timestamp_quality: TimestampQuality::Unknown,
            computer: None,
            user_identifier: None,
            process_id: None,
            thread_id: None,
            activity_id: None,
            related_activity_id: None,
            event_data: vec![],
            rendered_message: None,
            raw_record_reference: "ref".into(),
            raw_record_hash: hash.map(str::to_string),
            parser_name: "hideeyesaw-evtx".into(),
            parser_version: "1.0.0".into(),
            normalization_version: "1.0.0".into(),
            source_order: 0,
            parser_sequence: 0,
            source_reference: SourceReference {
                schema_version: "1.0.0".into(),
                source_artifact_id: artifact.into(),
                source_sha256: "a".repeat(64),
                source_channel: channel.map(str::to_string),
                record_id: record_id.map(|v| v.to_string()),
                source_offset: offset,
                source_length: None,
                raw_record_hash: hash.map(str::to_string),
                offset_status,
                reference_status: ReferenceStatus::Incomplete,
                parser_version: "1.0.0".into(),
                normalization_version: "1.0.0".into(),
                offset_unavailable_reason: None,
                reference_kind: ReferenceKind::ByteOffset,
                parser_sequence: 0,
            },
            normalization_warnings: vec![],
            created_at: Utc::now(),
        }
    }

    #[test]
    fn orders_by_offset_before_timestamp() {
        let sorted = sort_normalized_events(vec![
            event(
                "a",
                Some("Sec"),
                Some(200),
                Some(2),
                Some("2020-01-01T00:00:00Z"),
                Some(1),
                Some("bb"),
                "n2",
            ),
            event(
                "a",
                Some("Sec"),
                Some(100),
                Some(1),
                Some("2021-01-01T00:00:00Z"),
                Some(2),
                Some("aa"),
                "n1",
            ),
        ]);
        assert_eq!(sorted[0].normalized_event_id, "n1");
        assert_eq!(sorted[1].normalized_event_id, "n2");
    }

    #[test]
    fn nulls_are_deterministic() {
        let sorted = sort_normalized_events(vec![
            event("a", None, None, None, None, None, None, "b"),
            event("a", None, None, None, None, None, None, "a"),
        ]);
        assert_eq!(sorted[0].normalized_event_id, "a");
        assert_eq!(sorted[1].normalized_event_id, "b");
    }
}
