//! EVTX normalization: values, failures, limits, authorization, custody and export.
//!
//! All EVTX bytes are synthetic. No real-world event logs are committed.

mod support;

use hideeyesaw_artifact_intake::custody::read_chain;
use hideeyesaw_artifact_intake::normalize::{
    validate_normalized_event, validate_source_reference, EventDataEncodingLabel, EvtxParseResult,
    ExportError, ExportFormat, ExportRequest, IntegrityStatus, NormalizeError, Normalizer,
    OffsetStatus, ParseConfig, ParseRequest, ParseStatus, ParserAuditKind, ParserErrorState,
    ResourceLimitStatus, SourceReference, SourceValidationError, TimestampQuality, CSV_COLUMNS,
};
use hideeyesaw_domain::EntityId;
use hideeyesaw_policy::Caller;
use hideeyesaw_vault::ChainEventType;
use serde_json::{json, Value};
use std::io::{self, Write};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use support::events::{
    config, el, export_request, exporters, file, file_of, frames, limited, rec, request, template,
    text, u16v, Desk, El, Rec, NULL, V,
};
use support::{seal_evtx, Lab, MARKER};

fn secret(id: u64) -> Rec {
    rec(id).data(vec![el("EventData").add(el("Data").val(text(MARKER)))])
}

/// Everything required of a parse that did not account for the whole file.
fn assert_incomplete(
    desk: &Desk,
    bytes: &[u8],
    config: &ParseConfig,
    status: ParseStatus,
    code: &str,
) -> EvtxParseResult {
    let original = bytes.to_vec();
    let result = desk.parse(bytes, config);
    assert!(bytes == original, "original bytes changed");
    assert_eq!(result.parse_status, status, "{code}: {:?}", result.errors);
    assert_ne!(result.parse_status, ParseStatus::Complete);
    assert!(!result.is_truly_complete());
    assert!(
        result.errors.iter().any(|error| error.error_code == code),
        "{code}: {:?}",
        result.errors
    );
    assert_eq!(result.error_count, result.errors.len() as u64);
    assert_eq!(
        result.records.len() as u64,
        result.successfully_parsed_count
    );
    assert_eq!(
        result.record_count,
        result.successfully_parsed_count + result.failed_record_count + result.skipped_record_count
    );

    let chain = desk.chain(&result);
    assert_eq!(chain.len(), result.audit_events.len());
    assert_eq!(chain[0].reason, "evtx.parse_started");
    let end = chain.last().unwrap();
    assert_eq!(end.reason, "evtx.parse_completed");
    assert_eq!(end.metadata.as_map()["parse_status"], json!(status));
    let failed = chain.iter().filter(|e| e.reason == "evtx.record_failed");
    assert_eq!(failed.count() as u64, result.failed_record_count);

    let logs = serde_json::to_string(&(&chain, &result.errors, &result.warnings)).unwrap();
    assert!(!logs.contains(MARKER), "evidence text leaked into logs");

    let (summary, _) = desk
        .export(&result, &export_request(ExportFormat::ParseSummary))
        .unwrap();
    let summary: Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(summary["summary"]["parse_status"], json!(status));
    assert_eq!(summary["summary"]["errors"], json!(result.errors));
    result
}

fn events(desk: &Desk, bytes: &[u8]) -> EvtxParseResult {
    let result = desk.parse(bytes, &config());
    assert_eq!(
        result.parse_status,
        ParseStatus::Complete,
        "{:?}",
        result.errors
    );
    assert!(result.is_truly_complete());
    result
}

type Field = (Option<String>, Option<String>, EventDataEncodingLabel);

fn data_of(root: El) -> (Vec<Field>, Vec<String>) {
    let desk = Desk::new();
    let mut result = events(&desk, &file(&[rec(1).data(vec![root])]));
    let event = result.records.remove(0);
    let fields = event
        .event_data
        .into_iter()
        .map(|field| (field.name, field.value, field.encoding))
        .collect();
    (fields, event.normalization_warnings)
}

fn field(name: &str, value: &str, encoding: EventDataEncodingLabel) -> Field {
    (Some(name.into()), Some(value.into()), encoding)
}

// ---- values ----

#[test]
fn system_fields_and_source_reference_are_preserved() {
    let desk = Desk::new();
    let bytes = file(&[rec(9)]);
    let result = events(&desk, &bytes);
    let event = &result.records[0];
    assert_eq!(event.channel.as_deref(), Some("Security"));
    assert_eq!(event.provider_name.as_deref(), Some("HideEyeSaw-Synthetic"));
    assert_eq!(event.event_id, Some(json!(4624)));
    assert_eq!(event.record_id, Some(json!(9)));
    assert_eq!((event.process_id, event.thread_id), (Some(4242), Some(7)));
    assert_eq!(event.time_created.as_deref(), Some("2020-01-01T00:00:09Z"));
    assert_eq!(event.timestamp_quality, TimestampQuality::Exact);
    assert_eq!(event.normalization_warnings, [""; 0]);

    let (offset, length) = frames(&bytes)[0];
    assert_eq!(event.offset_status, OffsetStatus::Exact);
    assert_eq!(event.source_offset, Some(offset as u64));
    assert_eq!(event.source_length, Some(length as u64));
    let raw = hideeyesaw_artifact_intake::sha256_hex(&bytes[offset..offset + length]);
    assert_eq!(event.raw_record_hash, Some(raw));
}

#[test]
fn values_without_a_field_of_their_own_are_kept() {
    let desk = Desk::new();
    let root = el("Event")
        .add(
            el("System")
                .add(el("EventID").at("Qualifiers", u16v(16_384)).val(u16v(7)))
                .add(el("Channel").val(text("Application")))
                .add(el("Keywords").val(V(0x15, 0x8020_u64.to_le_bytes().to_vec())))
                .add(
                    el("Security").at("UserID", V(0x13, vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])),
                ),
        )
        .add(
            el("RenderingInfo")
                .at("Culture", text("en-US"))
                .add(el("Message").val(text("rendered")))
                .add(el("Level").val(text("Information"))),
        );
    let result = events(&desk, &file_of(&root));
    let event = &result.records[0];
    assert_eq!(event.keywords.as_deref(), Some("0x8020"));
    assert_eq!(event.user_identifier.as_deref(), Some("S-1-5-18"));
    assert_eq!(event.rendered_message.as_deref(), Some("rendered"));
    let others: Vec<_> = event
        .other_fields
        .iter()
        .map(|field| {
            (
                field.name.as_deref().unwrap(),
                field.value.as_deref().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        others,
        [
            ("Event/System/EventID/@Qualifiers", "16384"),
            ("Event/RenderingInfo/@Culture", "en-US"),
            ("Event/RenderingInfo/Level", "Information"),
        ]
    );
    // Values the event lacks are taken from the record header only with a warning.
    assert_eq!(event.timestamp_quality, TimestampQuality::Inferred);
    assert_eq!(event.record_id, Some(json!(1)));
    let warnings = event.normalization_warnings.join("\n");
    assert!(warnings.contains("no SystemTime"), "{warnings}");
    assert!(warnings.contains("no EventRecordID"), "{warnings}");
}

#[test]
fn event_data_keeps_every_element_and_type() {
    use EventDataEncodingLabel::{Hex, NullValue, TypedString, Unsupported, Utf16};
    let named = |name: &str, value: V| el("Data").at("Name", text(name)).val(value);
    let strings = V(0x81, text("one\0two\0").1);
    let (fields, warnings) = data_of(
        el("EventData")
            .add(named("unicode", text("naïve 日本 \u{1f512}")))
            .add(named("int8", V(0x03, vec![0xff])))
            .add(named("int64", V(0x09, (-5_i64).to_le_bytes().to_vec())))
            .add(named("bool", V(0x0d, vec![1, 0, 0, 0])))
            .add(named("null", NULL))
            .add(el("Data").at("Name", text("empty")))
            .add(el("Data").val(strings))
            .add(named("split", text("a")).val(text("b")))
            .add(named("float", V(0x0b, 1.5_f32.to_le_bytes().to_vec())))
            .add(el("Binary").val(V(0x0e, vec![0xde, 0xad])))
            .add(named("ansi", V(0x02, vec![0xe9])))
            .add(named("surrogate", V(0x01, vec![0x00, 0xd8])))
            .add(named("array", V(0x88, vec![1, 0, 0, 0])))
            .add(named("no-bytes", V(0x03, vec![]))),
    );
    assert_eq!(
        fields,
        [
            field("unicode", "naïve 日本 \u{1f512}", Utf16),
            field("int8", "-1", TypedString),
            field("int64", "-5", TypedString),
            field("bool", "true", TypedString),
            (Some("null".into()), None, NullValue),
            (Some("empty".into()), None, NullValue),
            (None, Some("one".into()), Utf16),
            (None, Some("two".into()), Utf16),
            field("split", "ab", Utf16),
            field("float", "1.5", TypedString),
            field("Binary", "dead", Hex),
            field("ansi", "e9", Hex),
            field("surrogate", "00d8", Hex),
            field("array", "01000000", Unsupported),
            field("no-bytes", "", Unsupported),
        ]
    );
    let warnings = warnings.join("\n");
    for expected in ["ANSI", "not valid UTF-16", "unsupported value type"] {
        assert!(warnings.contains(expected), "{expected}: {warnings}");
    }
}

#[test]
fn required_system_identifiers_still_reject_unsupported_encodings() {
    let desk = Desk::new();
    let mut record = rec(1);
    record.channel = Some(V(0x0e, vec![0xde, 0xad]));
    let result = desk.parse(&file(&[record]), &config());
    assert_ne!(result.parse_status, ParseStatus::Complete);
    assert_eq!(result.successfully_parsed_count, 0);
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.error_code == "binxml_decode"),
        "{:?}",
        result.errors
    );
}

#[test]
fn user_data_elements_are_named_by_path() {
    let (fields, _) = data_of(
        el("UserData").add(
            el("LogFileCleared")
                .at("xmlns", text("urn:synthetic"))
                .add(el("SubjectUserName").val(text("alice")))
                .add(el("Empty")),
        ),
    );
    let utf16 = EventDataEncodingLabel::Utf16;
    assert_eq!(
        fields,
        [
            field("LogFileCleared/@xmlns", "urn:synthetic", utf16),
            field("LogFileCleared/SubjectUserName", "alice", utf16),
            (
                Some("LogFileCleared/Empty".into()),
                None,
                EventDataEncodingLabel::NullValue
            ),
        ]
    );
}

#[test]
fn an_identifier_that_is_not_a_number_is_reported() {
    let desk = Desk::new();
    let root = el("Event").add(
        el("System")
            .add(el("EventID").val(text("007")))
            .add(el("Task").val(text("logon"))),
    );
    let result = events(&desk, &file_of(&root));
    let event = &result.records[0];
    assert_eq!(event.event_id, Some(json!("007")));
    assert_eq!(event.task, None);
    let warnings = event.normalization_warnings.join("\n");
    assert!(
        warnings.contains("task is not a 32-bit number: logon"),
        "{warnings}"
    );
}

#[test]
fn normalized_ids_are_stable_and_distinct() {
    let desk = Desk::new();
    let bytes = file(&[rec(5), rec(5), rec(6)]);
    let ids = |result: &EvtxParseResult| -> Vec<String> {
        let records = result.records.iter();
        records.map(|r| r.normalized_event_id.clone()).collect()
    };
    let first = ids(&events(&desk, &bytes));
    assert_eq!(first, ids(&events(&desk, &bytes)));
    let distinct: std::collections::HashSet<_> = first.iter().collect();
    assert_eq!(distinct.len(), 3);
}

// ---- failures ----

#[test]
fn unusable_files_fail_with_the_whole_range_reported() {
    let valid = file(&[secret(1)]);
    let damaged = |at: usize, value: u8| {
        let mut bytes = valid.clone();
        bytes[at] = value;
        bytes
    };
    let mut version = damaged(38, 9);
    seal_evtx(&mut version);
    let mut header_size = damaged(32, 64);
    seal_evtx(&mut header_size);
    for (bytes, code) in [
        (valid[..100].to_vec(), "truncated_header"),
        (Vec::new(), "truncated_header"),
        (damaged(0, b'X'), "missing_magic"),
        (version, "unsupported_version"),
        (header_size, "invalid_header_size"),
        (damaged(24, 99), "header_checksum"),
    ] {
        let desk = Desk::new();
        let result = assert_incomplete(&desk, &bytes, &config(), ParseStatus::Failed, code);
        let error = &result.errors[0];
        assert_eq!(error.parser_state, ParserErrorState::FileFailure);
        assert_eq!(error.source_offset, Some(0));
        assert_eq!(error.source_length, Some(bytes.len() as u64));
    }
}

#[test]
fn a_corrupted_record_cannot_be_complete() {
    let mut magic = file(&[secret(1), secret(2), secret(3)]);
    let (at, length) = frames(&magic)[1];
    let rest = (frames(&magic)[2].0 + frames(&magic)[2].1 - at) as u64;
    let mut size = magic.clone();
    let mut body = magic.clone();
    magic[at] = 0xff;
    size[at + 4] = 0xff;
    size[at + 5] = 0xff;
    // An unknown token right after the record header.
    body[at + 24] = 0x3f;
    for (mut bytes, code, id, range, parsed) in [
        (magic, "corrupted_record", None, rest, 1),
        (size, "invalid_record_length", Some(json!(2)), rest, 1),
        (body, "binxml_decode", Some(json!(2)), length as u64, 2),
    ] {
        seal_evtx(&mut bytes);
        let desk = Desk::new();
        let result = assert_incomplete(&desk, &bytes, &config(), ParseStatus::Partial, code);
        assert_eq!(result.successfully_parsed_count, parsed, "{code}");
        assert_eq!(result.failed_record_count, 1, "{code}");
        assert_eq!(result.first_failed_sequence, Some(1), "{code}");
        assert_eq!(result.errors.len(), 1, "{code}");
        let error = &result.errors[0];
        assert_eq!(error.parser_state, ParserErrorState::RecordFailure);
        assert_eq!(error.record_id, id, "{code}");
        assert_eq!(error.source_offset, Some(at as u64), "{code}");
        assert_eq!(error.source_length, Some(range), "{code}");
    }
}

#[test]
fn a_failure_before_the_first_record_fails_the_parse() {
    let mut bytes = file(&[secret(1)]);
    bytes[support::FIRST_RECORD] = 0xff;
    seal_evtx(&mut bytes);
    let desk = Desk::new();
    let result = assert_incomplete(
        &desk,
        &bytes,
        &config(),
        ParseStatus::Failed,
        "corrupted_record",
    );
    assert_eq!(result.last_successful_sequence, None);
}

#[test]
fn unparsed_source_bytes_are_never_complete() {
    let valid = file(&[secret(1)]);
    let end = valid.len() as u64;
    let mut trailing = valid.clone();
    trailing.extend([0xaa; 100]);
    // The first bytes are zero, so only a scan of the whole slot finds the data.
    let mut unrecognized = valid.clone();
    unrecognized.extend([0; 65_536]);
    *unrecognized.last_mut().unwrap() = 1;
    let mut missing = valid.clone();
    missing[42] = 2;
    seal_evtx(&mut missing);
    let mut dirty = missing.clone();
    dirty[120] = 1;
    for (bytes, code, range) in [
        (trailing, "trailing_bytes", Some((end, 100))),
        (unrecognized, "unrecognized_chunk", Some((end, 65_536))),
        (missing, "missing_chunks", None),
        (dirty, "missing_chunks", None),
    ] {
        let desk = Desk::new();
        let result = assert_incomplete(&desk, &bytes, &config(), ParseStatus::Partial, code);
        assert_eq!(result.successfully_parsed_count, 1, "{code}");
        let error = &result.errors[0];
        assert_eq!(error.source_offset.zip(error.source_length), range);
    }
}

#[test]
fn a_damaged_chunk_does_not_hide_the_next_one() {
    let (first, second) = (file(&[secret(1)]), file(&[secret(2)]));
    let join = |damage: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = first.clone();
        bytes[42] = 2;
        seal_evtx(&mut bytes);
        damage(&mut bytes);
        bytes.extend(&second[4_096..]);
        bytes
    };
    let checksum = join(&|bytes| bytes[support::FIRST_RECORD + 30] ^= 1);
    let free_space = join(&|bytes| bytes[4_096 + 48..4_096 + 52].fill(0xff));
    let magic = join(&|bytes| bytes[4_096] = 0);
    for (bytes, code) in [
        (checksum, "chunk_checksum"),
        (free_space, "invalid_free_space"),
        (magic, "unrecognized_chunk"),
    ] {
        let desk = Desk::new();
        let result = assert_incomplete(&desk, &bytes, &config(), ParseStatus::Partial, code);
        assert_eq!(result.records[0].record_id, Some(json!(2)), "{code}");
        let error = &result.errors[0];
        assert_eq!(error.source_offset, Some(4_096), "{code}");
        assert_eq!(error.source_length, Some(65_536), "{code}");
    }
}

#[test]
fn unusual_metadata_is_kept_with_a_warning() {
    let desk = Desk::new();
    let mut broken_channel = rec(1);
    broken_channel.channel = Some(V(0x01, vec![b'S', 0, 0x00, 0xd8]));
    let mut no_channel = rec(2);
    no_channel.channel = None;
    let mut bad_time = rec(3);
    bad_time.time = u64::MAX;
    let mut other_header = rec(4);
    other_header.header_id = 40;
    let result = events(
        &desk,
        &file(&[broken_channel, no_channel, bad_time, other_header]),
    );
    let find = |id: u64| {
        let mut records = result.records.iter();
        records.find(|r| r.record_id == Some(json!(id))).unwrap()
    };
    let warned = |id: u64, text: &str| {
        let warnings = find(id).normalization_warnings.join("\n");
        assert!(warnings.contains(text), "{id}: {warnings}");
    };
    assert_eq!(find(1).channel.as_deref(), Some("S\u{fffd}"));
    warned(1, "not valid Unicode");
    assert_eq!(find(2).channel, None);
    warned(2, "no channel");
    assert_eq!(find(3).time_created, None);
    assert_eq!(find(3).time_created_filetime, Some(u64::MAX));
    assert_eq!(find(3).timestamp_quality, TimestampQuality::Invalid);
    warned(3, "timestamp is invalid");
    warned(4, "has 40");
    assert_eq!(result.warning_count, 4);
}

#[test]
fn slack_space_is_reported() {
    let desk = Desk::new();
    let mut bytes = file(&[rec(1)]);
    *bytes.last_mut().unwrap() = 7;
    let result = events(&desk, &bytes);
    assert!(
        result.warnings[0].contains("1 non-zero bytes"),
        "{:?}",
        result.warnings
    );
}

#[test]
fn a_hash_mismatch_stops_before_parsing() {
    let desk = Desk::new();
    let bytes = file(&[secret(1)]);
    let mut request = request();
    request.declared_sha256 = Some("0".repeat(64));
    let result = desk
        .session()
        .parse_bytes(&request, &bytes, &config())
        .unwrap();
    assert_eq!(result.parse_status, ParseStatus::Failed);
    assert_eq!(result.integrity_status, IntegrityStatus::Mismatch);
    assert_eq!(
        result.errors[0].parser_state,
        ParserErrorState::IntegrityFailure
    );
    assert_eq!(result.record_count, 0);
    let chain = desk.chain(&result);
    assert_eq!(chain[1].event_type, ChainEventType::IntegrityCheckFailed);

    request.declared_sha256 = Some(result.source_sha256);
    let result = desk
        .session()
        .parse_bytes(&request, &bytes, &config())
        .unwrap();
    assert_eq!(result.parse_status, ParseStatus::Complete);
    assert_eq!(result.integrity_status, IntegrityStatus::Verified);
}

#[test]
fn cancellation_reports_what_was_left() {
    let desk = Desk::new();
    let bytes = file(&[secret(1)]);
    let config = ParseConfig {
        cancelled: Some(Arc::new(AtomicBool::new(true))),
        ..config()
    };
    let result = assert_incomplete(&desk, &bytes, &config, ParseStatus::Cancelled, "cancelled");
    assert_eq!(result.errors[0].source_length, Some(bytes.len() as u64));
}

#[test]
fn stopping_at_the_first_failure_reports_the_rest() {
    let mut bytes = file(&[secret(1), secret(2), secret(3)]);
    let frames = frames(&bytes);
    bytes[frames[1].0 + 24] = 0x3f;
    seal_evtx(&mut bytes);
    let config = ParseConfig {
        stop_on_record_failure: true,
        ..config()
    };
    let desk = Desk::new();
    let code = "stopped_on_record_failure";
    let result = assert_incomplete(&desk, &bytes, &config, ParseStatus::Partial, code);
    assert_eq!(result.record_count, 2);
    assert_eq!(result.errors[1].source_offset, Some(frames[2].0 as u64));
}

// ---- limits ----

#[test]
fn every_limit_stops_with_the_first_unprocessed_byte() {
    let bytes = file(&[secret(1), secret(2), secret(3)]);
    let third = frames(&bytes)[2].0;
    let memory = bytes.len() as u64;
    let cases = [
        (
            "max_record_count",
            limited(|l| l.max_record_count = 2),
            Some(third),
            2,
        ),
        (
            "max_evtx_file_size_bytes",
            limited(|l| l.max_evtx_file_size_bytes = 100),
            Some(0),
            0,
        ),
        (
            "max_parser_memory_bytes",
            limited(|l| l.max_parser_memory_bytes = memory),
            Some(support::FIRST_RECORD),
            0,
        ),
        (
            "max_processing_time_seconds",
            limited(|l| l.max_processing_time_seconds = 0),
            Some(0),
            0,
        ),
        (
            "max_output_record_count",
            limited(|l| l.max_output_record_count = 2),
            Some(third),
            2,
        ),
        (
            "max_concurrent_parsing_jobs",
            limited(|l| l.max_concurrent_parsing_jobs = 0),
            None,
            0,
        ),
    ];
    for (code, config, offset, parsed) in cases {
        let desk = Desk::new();
        let result = assert_incomplete(&desk, &bytes, &config, ParseStatus::ResourceLimited, code);
        assert_eq!(result.resource_limit_status, ResourceLimitStatus::Exceeded);
        assert_eq!(result.active_limits, config.limits);
        assert_eq!(result.successfully_parsed_count, parsed, "{code}");
        assert_eq!(
            result.last_successful_sequence,
            parsed.checked_sub(1),
            "{code}"
        );
        let error = &result.errors[0];
        assert_eq!(error.parser_state, ParserErrorState::ResourceFailure);
        assert_eq!(error.source_offset, offset.map(|at| at as u64), "{code}");
        let expected = offset.map(|at| (bytes.len() - at) as u64);
        assert_eq!(error.source_length, expected, "{code}");
        let audited = result.audit_events.iter().any(|event| {
            event.kind == ParserAuditKind::ResourceLimited && event.metadata["limit"] == code
        });
        assert!(audited, "{code}");
    }
}

#[test]
fn an_output_limit_counts_every_record_it_drops() {
    let desk = Desk::new();
    let bytes = file(&[rec(1), rec(2), rec(3)]);
    let result = desk.parse(&bytes, &limited(|l| l.max_output_record_count = 1));
    assert_eq!((result.record_count, result.skipped_record_count), (3, 2));
    assert_eq!(result.first_failed_sequence, Some(1));
    assert_eq!(result.errors.len(), 1);
}

#[test]
fn an_oversized_record_fails_alone() {
    let long = "x".repeat(9_000);
    let big = |root: El| rec(2).data(vec![root]);
    let data = el("EventData").add(el("Data").val(text(&long)));
    let name = el("EventData").add(el("Data").at("Name", text(&long)).val(text("v")));
    let message = el("RenderingInfo").add(el("Message").val(text(&long)));
    let many = (0..257).fold(el("EventData"), |root, _| root.add(el("Data").val(NULL)));
    for (root, code) in [
        (data.clone(), "max_event_data_size"),
        (name, "max_event_data_size"),
        (message, "max_rendered_message_size"),
        (many, "event_data_field_count"),
    ] {
        let desk = Desk::new();
        let bytes = file(&[rec(1), big(root), rec(3)]);
        let result = assert_incomplete(&desk, &bytes, &config(), ParseStatus::Partial, code);
        assert_eq!(result.successfully_parsed_count, 2, "{code}");
        assert_eq!(result.failed_record_count, 1, "{code}");
        assert_eq!(result.resource_limit_status, ResourceLimitStatus::Exceeded);
        assert_eq!(result.errors[0].record_id, Some(json!(2)));
    }

    // A larger configured limit is honored.
    let desk = Desk::new();
    let result = desk.parse(
        &file(&[big(data)]),
        &limited(|l| l.max_event_data_size = 10_000),
    );
    assert_eq!(result.parse_status, ParseStatus::Complete);
    assert_eq!(
        result.records[0].event_data[0].value.as_deref(),
        Some(long.as_str())
    );
}

#[test]
fn a_busy_workspace_refuses_another_parse() {
    use hideeyesaw_artifact_intake::guard::JobSlot;
    let desk = Desk::new();
    let bytes = file(&[rec(1)]);
    let config = limited(|l| l.max_concurrent_parsing_jobs = 1);
    let slot = JobSlot::acquire(&desk.dir.path().join("temporary/normalize"), 1).unwrap();
    let result = desk.parse(&bytes, &config);
    assert_eq!(result.parse_status, ParseStatus::ResourceLimited);
    assert_eq!(result.errors[0].error_code, "max_concurrent_parsing_jobs");
    drop(slot);
    assert_eq!(
        desk.parse(&bytes, &config).parse_status,
        ParseStatus::Complete
    );
}

// ---- authorization and the vault ----

#[test]
fn an_unauthorized_parse_leaves_no_custody_file() {
    let desk = Desk::new();
    let change = |edit: &dyn Fn(&mut ParseRequest)| {
        let mut request = request();
        edit(&mut request);
        request
    };
    for request in [
        change(&|r| r.actor_id = "stranger".into()),
        change(&|r| r.case_id = "CASE-OTHER".into()),
    ] {
        let refused = desk
            .session()
            .parse_bytes(&request, &file(&[rec(1)]), &config());
        assert!(matches!(refused, Err(NormalizeError::Unauthorized(_))));
    }
    let blank = change(&|r| r.artifact_id = " ".into());
    let refused = desk.session().parse_bytes(&blank, &[], &config());
    assert!(matches!(refused, Err(NormalizeError::InvalidRequest(_))));
    let custody = desk.dir.path().join("custody");
    assert_eq!(std::fs::read_dir(custody).unwrap().count(), 0);
}

#[test]
fn vaulted_evidence_uses_the_vaults_own_record() {
    let lab = Lab::new();
    exporters(&lab.cfg.authorization);
    let bytes = file(&[rec(1), rec(2)]);
    let bundle = lab.file("a.evtx", &bytes);
    lab.assert_accepted(&bundle, &bytes);
    let id = EntityId::parse(bundle.result.artifact_id.as_deref().unwrap()).unwrap();
    let workspace = lab.dir.path().join("workspace");
    let session = Normalizer::new(&workspace, &lab.cfg.authorization).unwrap();
    let analyst = Caller::from("analyst-test");
    let mut vault = lab.vault();

    let result = session
        .parse_vaulted(&mut vault, id, &analyst, &config())
        .unwrap();
    assert_eq!(result.parse_status, ParseStatus::Complete);
    assert_eq!(result.integrity_status, IntegrityStatus::Verified);
    assert_eq!(result.case_id, "CASE-TEST");
    assert_eq!(result.source_artifact_id, id.to_string());

    let stranger = session.parse_vaulted(&mut vault, id, &"stranger".into(), &config());
    assert!(matches!(stranger, Err(NormalizeError::Vault(_))));

    let small = limited(|l| l.max_evtx_file_size_bytes = 100);
    let result = session
        .parse_vaulted(&mut vault, id, &analyst, &small)
        .unwrap();
    assert_eq!(result.parse_status, ParseStatus::ResourceLimited);

    // Damage the stored copy: the parse reports it, and once the vault has quarantined the
    // artifact its content is not read at all.
    let sha256 = bundle.result.sha256.unwrap();
    let blob = find(&lab.vault_root, &sha256).expect("stored blob");
    let mut permissions = std::fs::metadata(&blob).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
    std::fs::set_permissions(&blob, permissions).unwrap();
    std::fs::write(&blob, b"altered").unwrap();
    let result = session
        .parse_vaulted(&mut vault, id, &analyst, &config())
        .unwrap();
    assert_eq!(result.parse_status, ParseStatus::Failed);
    assert_eq!(result.integrity_status, IntegrityStatus::Mismatch);

    let _ = vault.verify_artifact(id, "analyst-test");
    let refused = session.parse_vaulted(&mut vault, id, &analyst, &config());
    assert!(matches!(refused, Err(NormalizeError::Vault(_))));
    exporters(vault.authorization());
    let custodian = Caller::from("custodian-test");
    let result = session
        .parse_vaulted(&mut vault, id, &custodian, &config())
        .unwrap();
    assert_eq!(result.parse_status, ParseStatus::Quarantined);
    assert_eq!(result.errors[0].error_code, "artifact_quarantined");
    let chain = read_chain(&session.chain_path(&result.parse_request_id)).unwrap();
    assert_eq!(
        chain.last().unwrap().metadata.as_map()["parse_status"],
        "quarantined"
    );
}

fn find(root: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    std::fs::read_dir(root).ok()?.flatten().find_map(|entry| {
        let path = entry.path();
        if path.is_dir() {
            return find(&path, name);
        }
        path.file_name()?.to_str()?.contains(name).then_some(path)
    })
}

// ---- export ----

#[test]
fn exports_carry_every_event_and_the_parse_outcome() {
    let desk = Desk::new();
    let mut bytes = file(&[rec(1), rec(2), rec(3)]);
    let at = frames(&bytes)[1].0;
    bytes[at + 24] = 0x3f;
    seal_evtx(&mut bytes);
    let parse = desk.parse(&bytes, &config());
    let json = |format| -> Value {
        let (text, _) = desk.export(&parse, &export_request(format)).unwrap();
        serde_json::from_str(&text).unwrap()
    };

    let array = json(ExportFormat::JsonArray);
    assert_eq!(array["events"], json!(parse.records));
    assert_eq!(array["events"][0]["computer"], Value::Null);
    assert_eq!(array["export"]["parse_status"], "partial");
    assert_eq!(array["export"]["counts"]["failed_record_count"], 1);
    assert_eq!(json(ExportFormat::Errors)["errors"], json!(parse.errors));

    let (lines, receipt) = desk
        .export(&parse, &export_request(ExportFormat::JsonLines))
        .unwrap();
    let lines: Vec<Value> = lines
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["export"]["counts"], array["export"]["counts"]);
    assert_eq!(json!(lines[1..]), array["events"]);
    assert_eq!(receipt.exported_count, 2);

    // The same parse always exports the same bytes, and the custody record can prove it.
    let (first, receipt) = desk
        .export(&parse, &export_request(ExportFormat::JsonArray))
        .unwrap();
    let (second, _) = desk
        .export(&parse, &export_request(ExportFormat::JsonArray))
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(
        receipt.sha256,
        hideeyesaw_artifact_intake::sha256_hex(first.as_bytes())
    );
    let recorded = desk.chain(&parse).into_iter().any(|event| {
        event.event_type == ChainEventType::Exported
            && event.metadata.as_map()["sha256"] == json!(receipt.sha256)
    });
    assert!(recorded);
}

fn csv_rows(text: &str) -> Vec<Vec<String>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(text.as_bytes());
    let rows = reader.records().map(Result::unwrap);
    rows.map(|row| row.iter().map(str::to_string).collect())
        .collect()
}

#[test]
fn csv_quotes_neutralizes_and_records_truncation() {
    let desk = Desk::new();
    let message = |id, text_: &str| {
        rec(id).data(vec![el("RenderingInfo").add(el("Message").val(text(text_)))])
    };
    let mut formula = message(2, "-42");
    formula.channel = Some(text("=cmd|'/c calc'!A1"));
    let tricky = "a,\"b\"\r\nc";
    let parse = events(&desk, &file(&[message(1, tricky), formula]));
    let column = |name: &str| CSV_COLUMNS.iter().position(|c| *c == name).unwrap();
    let (channel, rendered) = (column("channel"), column("rendered_message"));

    let request = export_request(ExportFormat::Csv);
    let (text, receipt) = desk.export(&parse, &request).unwrap();
    let rows = csv_rows(&text);
    assert_eq!(rows[0], CSV_COLUMNS);
    assert_eq!(rows.len(), 3);
    let (formula, plain) = (&rows[1], &rows[2]);
    assert_eq!(formula[channel], "'=cmd|'/c calc'!A1");
    assert_eq!(formula[rendered], "-42");
    assert_eq!(plain[rendered], tricky);
    assert_eq!(receipt.truncated_field_count, 0);
    assert_eq!(
        parse.records[0].channel.as_deref(),
        Some("=cmd|'/c calc'!A1")
    );

    let raw = ExportRequest {
        neutralize_csv_formulas: false,
        max_csv_field_chars: Some(80),
        ..request.clone()
    };
    let (text, receipt) = desk.export(&parse, &raw).unwrap();
    assert_eq!(csv_rows(&text)[1][channel], "=cmd|'/c calc'!A1");
    assert_eq!(receipt.truncated_field_count, 0);

    let short = ExportRequest {
        max_csv_field_chars: Some(3),
        ..request
    };
    let (text, receipt) = desk.export(&parse, &short).unwrap();
    assert_eq!(csv_rows(&text)[2][rendered], "a,\"");
    assert!(receipt.truncated_field_count > 0);
    assert_eq!(
        receipt.audit_event.metadata["truncated_field_count"],
        json!(receipt.truncated_field_count)
    );
}

#[test]
fn an_approval_covers_only_the_export_it_was_given_for() {
    let desk = Desk::new();
    let parse = events(&desk, &file(&[rec(1)]));
    let approved = desk.approve(&parse, &export_request(ExportFormat::ParseSummary));
    let other = ExportRequest {
        format: ExportFormat::JsonArray,
        ..approved.clone()
    };
    let mut out = Vec::new();
    let refused = desk.session().export_to(&parse, &other, &mut out);
    assert!(matches!(refused, Err(ExportError::Unauthorized(_))));
    assert!(out.is_empty());
    let denied = |parse| {
        let chain = desk.chain(parse).into_iter();
        chain.filter(|e| e.reason == "evtx.export_denied").count()
    };
    assert_eq!(denied(&parse), 2);

    // Someone outside the case is refused without being able to write to the chain.
    let outsider = ExportRequest {
        actor_id: "stranger".into(),
        ..export_request(ExportFormat::JsonArray)
    };
    let refused = desk.session().export_to(&parse, &outsider, &mut out);
    assert!(matches!(refused, Err(ExportError::Unauthorized(_))));
    assert_eq!(denied(&parse), 2);
}

#[test]
fn a_parse_result_must_match_its_custody_record() {
    let desk = Desk::new();
    let parse = events(&desk, &file(&[rec(1)]));
    let edit = |change: &dyn Fn(&mut EvtxParseResult)| {
        let mut parse = parse.clone();
        change(&mut parse);
        parse
    };
    for forged in [
        edit(&|p| p.case_id = "CASE-OTHER".into()),
        edit(&|p| p.source_artifact_id = "another".into()),
        edit(&|p| p.parse_request_id = "../../etc/passwd".into()),
        edit(&|p| p.parse_request_id = EntityId::new_v7().to_string()),
    ] {
        let request = export_request(ExportFormat::JsonArray);
        let refused = desk.session().export_to(&forged, &request, &mut Vec::new());
        assert!(matches!(refused, Err(ExportError::InvalidRequest(_))));
    }
}

struct FullDisk;

impl Write for FullDisk {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("no space at /secret/path"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn failed_exports_are_structured_and_recorded() {
    let desk = Desk::new();
    let bytes = file(&[secret(1)]);
    let parse = events(&desk, &bytes);
    let small = desk.parse(&bytes, &limited(|l| l.max_export_size_bytes = 500));
    let mut malformed = parse.clone();
    malformed.records[0].source_offset = Some(0);
    let mut foreign = parse.clone();
    foreign.records[0].source_artifact_id = "another".into();
    foreign.records[0].source_reference.source_artifact_id = "another".into();

    let export = |parse: &EvtxParseResult, out: &mut dyn Write, code: &str| {
        let request = desk.approve(parse, &export_request(ExportFormat::JsonArray));
        let Err(ExportError::Failed(error)) = desk.session().export_to(parse, &request, out) else {
            panic!("{code}: the export must fail");
        };
        assert_eq!(error.error_code, code);
        assert_eq!(error.parser_state, ParserErrorState::ExportFailure);
        assert!(!error.error_message.contains("/secret"));
        let last = desk.chain(parse).pop().unwrap();
        assert_eq!(last.reason, "evtx.export_failed");
        assert_eq!(last.metadata.as_map()["error_code"], code);
        assert!(!serde_json::to_string(&last).unwrap().contains(MARKER));
    };
    export(&parse, &mut FullDisk, "export_write_failed");
    let mut out = Vec::new();
    export(&small, &mut out, "max_export_size_bytes");
    assert!(out.len() <= 500);
    export(&malformed, &mut Vec::new(), "malformed_output");
    export(&foreign, &mut Vec::new(), "malformed_output");
}

#[test]
fn an_export_file_appears_only_when_complete() {
    use std::os::unix::fs::PermissionsExt;
    let desk = Desk::new();
    let bytes = file(&[rec(1)]);
    let parse = events(&desk, &bytes);
    let exports = desk.dir.path().join("exports");
    let count = || std::fs::read_dir(&exports).unwrap().count();

    let small = desk.parse(&bytes, &limited(|l| l.max_export_size_bytes = 500));
    let request = desk.approve(&small, &export_request(ExportFormat::Csv));
    assert!(matches!(
        desk.session().export(&small, &request),
        Err(ExportError::Failed(_))
    ));
    assert_eq!(count(), 0);

    let request = desk.approve(&parse, &export_request(ExportFormat::Csv));
    let receipt = desk.session().export(&parse, &request).unwrap();
    assert_eq!(count(), 1);
    let path = receipt.path.unwrap();
    assert_eq!(path.extension().unwrap(), "csv");
    let written = std::fs::read(&path).unwrap();
    assert_eq!(
        receipt.sha256,
        hideeyesaw_artifact_intake::sha256_hex(&written)
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let request = desk.approve(&parse, &export_request(ExportFormat::Csv));
    let session = desk.session();
    std::fs::remove_dir_all(&exports).unwrap();
    let failed = session.export(&parse, &request);
    let Err(ExportError::Failed(error)) = failed else {
        panic!("an unwritable export directory must fail the export: {failed:?}");
    };
    assert_eq!(error.error_code, "export_write_failed");
}

// ---- source references ----

#[test]
fn source_reference_validation_is_strict() {
    use SourceValidationError as E;
    let good = SourceReference::exact_offset(
        "artifact-1",
        "a".repeat(64),
        Some("Security".into()),
        Some("1".into()),
        10,
        5,
        Some("b".repeat(64)),
        "1.0.0",
        "1.0.0",
        0,
    );
    let check = |change: &dyn Fn(&mut SourceReference)| {
        let mut reference = good.clone();
        change(&mut reference);
        validate_source_reference(&reference, Some(100)).unwrap_err()
    };
    assert_eq!(validate_source_reference(&good, Some(100)), Ok(()));
    assert_eq!(
        check(&|r| r.source_artifact_id.clear()),
        E::MissingArtifactId
    );
    assert!(matches!(
        check(&|r| r.source_sha256 = "xyz".into()),
        E::InvalidArtifactReference(_)
    ));
    assert_eq!(
        check(&|r| r.source_offset = Some(100)),
        E::OffsetBeyondArtifact
    );
    assert_eq!(
        check(&|r| r.source_length = Some(91)),
        E::OffsetBeyondArtifact
    );
    assert_eq!(check(&|r| r.source_length = Some(0)), E::InvalidLength);
    assert_eq!(check(&|r| r.source_offset = None), E::InvalidOffset);
    assert_eq!(
        check(&|r| r.offset_status = OffsetStatus::Invalid),
        E::InvalidOffset
    );
    assert_eq!(
        check(&|r| r.offset_status = OffsetStatus::Unavailable),
        E::InvalidOffset
    );
    assert_eq!(
        check(&|r| r.parser_version.clear()),
        E::MissingParserVersion
    );
    assert_eq!(
        check(&|r| r.normalization_version.clear()),
        E::MissingNormalizationVersion
    );

    let mut negative = serde_json::to_value(&good).unwrap();
    negative["source_offset"] = json!(-1);
    assert!(serde_json::from_value::<SourceReference>(negative).is_err());
}

#[test]
fn an_unavailable_offset_uses_a_labeled_non_byte_reference() {
    let fallback = |reason: &str| {
        SourceReference::non_byte_fallback(
            "artifact-1",
            "a".repeat(64),
            Some("Security".into()),
            Some("7".into()),
            Some("b".repeat(64)),
            "1.0.0",
            "1.0.0",
            3,
            reason,
        )
    };
    let reference = fallback("the source is an API export");
    assert_eq!(validate_source_reference(&reference, None), Ok(()));
    assert_eq!(reference.source_offset, None);
    let text = reference.raw_record_reference_string();
    assert!(text.starts_with("non_byte:artifact=artifact-1;channel=Security;record_id=7;seq=3;"));
    assert!(!text.contains("offset="));
    assert_eq!(
        validate_source_reference(&fallback(" "), None),
        Err(SourceValidationError::MissingOffsetReason)
    );
}

#[test]
fn a_lost_identifier_is_rejected() {
    let desk = Desk::new();
    let event = events(&desk, &file(&[rec(1)])).records.remove(0);
    assert_eq!(
        validate_normalized_event(&event, Some("4624"), None),
        Ok(())
    );
    let mut lost = event.clone();
    lost.event_id = None;
    assert_eq!(
        validate_normalized_event(&lost, Some("4624"), None),
        Err(SourceValidationError::MissingEventId)
    );
    lost = event;
    lost.record_id = None;
    assert_eq!(
        validate_normalized_event(&lost, None, None),
        Err(SourceValidationError::MissingRecordId)
    );
}

#[test]
fn hostile_templates_end_without_a_panic() {
    // Flip every byte of one record's body in turn; checksums are recalculated each time.
    let desk = Desk::new();
    let mut valid = Vec::new();
    template(
        &mut valid,
        &el("Event").add(el("EventData").add(el("Data").val(u16v(7)))),
    );
    for at in 0..valid.len() {
        for value in [0x00, 0x7f, 0xff] {
            let mut xml = valid.clone();
            xml[at] = value;
            let result = desk.parse(&support::raw_evtx(&xml), &config());
            let defect = result
                .errors
                .iter()
                .any(|e| e.error_code == "parser_defect");
            assert!(!defect, "byte {at} = {value:#x}");
            assert_eq!(result.record_count, 1);
        }
    }
}
