//! Deterministic ordering for normalized EVTX events.

use super::types::{NormalizedEvent, OffsetStatus};
use serde_json::Value;
use std::borrow::Cow;
use std::cmp::Ordering;

/// Ordering configuration version.
pub const ORDERING_VERSION: &str = "1.0.0";

/// A value that sorts after every present value when it is missing.
type Last<T> = (bool, Option<T>);

fn last<T>(value: Option<T>) -> Last<T> {
    (value.is_none(), value)
}

/// Numbers sort by value and before text.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Identifier<'a> {
    Number(u64),
    Text(Cow<'a, str>),
}

fn identifier(value: &Value) -> Identifier<'_> {
    match value {
        Value::String(text) => Identifier::Text(text.into()),
        other => other.as_u64().map_or_else(
            || Identifier::Text(other.to_string().into()),
            Identifier::Number,
        ),
    }
}

/// Compare two events under the ordering contract.
#[must_use]
pub fn compare_normalized_events(a: &NormalizedEvent, b: &NormalizedEvent) -> Ordering {
    let key = |event: &NormalizedEvent| {
        let exact = event.offset_status == OffsetStatus::Exact;
        last(event.source_offset.filter(|_| exact))
    };
    // UTC text of one fixed shape would sort by time, but fractions vary in length.
    let time = |event: &NormalizedEvent| last(event.time_created_filetime);
    a.source_artifact_id
        .cmp(&b.source_artifact_id)
        .then_with(|| last(a.channel.as_ref()).cmp(&last(b.channel.as_ref())))
        .then_with(|| key(a).cmp(&key(b)))
        .then_with(|| {
            let id = |event| last(Option::map(event, identifier));
            id(a.record_id.as_ref()).cmp(&id(b.record_id.as_ref()))
        })
        .then_with(|| time(a).cmp(&time(b)))
        .then_with(|| {
            let id = |event| last(Option::map(event, identifier));
            id(a.event_id.as_ref()).cmp(&id(b.event_id.as_ref()))
        })
        .then_with(|| last(a.raw_record_hash.as_ref()).cmp(&last(b.raw_record_hash.as_ref())))
        .then_with(|| a.normalized_event_id.cmp(&b.normalized_event_id))
}

/// Deterministic record ordering for export and comparison.
///
/// Primary order:
/// 1. source artifact id
/// 2. channel
/// 3. exact source offset when available
/// 4. record id when available
/// 5. event timestamp
/// 6. event id
/// 7. raw-record hash
/// 8. normalized_event_id
///
/// Missing values sort last at every step, and numeric identifiers compare as numbers.
/// Does not mutate original evidence; returns a new vector.
/// `source_order` / `parser_sequence` on each record preserve parser encounter order.
#[must_use]
pub fn sort_normalized_events(mut events: Vec<NormalizedEvent>) -> Vec<NormalizedEvent> {
    events.sort_by(compare_normalized_events);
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
            source_sha256: "a".repeat(64),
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
            time_created_filetime: ts.map(|_| 1),
            record_written_filetime: None,
            timestamp_quality: TimestampQuality::Unknown,
            computer: None,
            user_identifier: None,
            process_id: None,
            thread_id: None,
            activity_id: None,
            related_activity_id: None,
            event_data: vec![],
            other_fields: vec![],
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

    #[test]
    fn missing_values_sort_last_and_numbers_compare_as_numbers() {
        let ids = |events| -> Vec<String> {
            sort_normalized_events(events)
                .into_iter()
                .map(|e| e.normalized_event_id)
                .collect()
        };
        let at =
            |channel, offset, record, id| event("a", channel, offset, record, None, None, None, id);
        assert_eq!(
            ids(vec![
                at(None, Some(1), None, "no-channel"),
                at(Some("S"), None, None, "no-offset-or-id"),
                at(Some("S"), None, Some(10), "ten"),
                at(Some("S"), None, Some(2), "two"),
                at(Some("S"), Some(9), None, "offset"),
            ]),
            ["offset", "two", "ten", "no-offset-or-id", "no-channel"]
        );
    }
}
