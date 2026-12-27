//! Regression fixtures for EVTX normalization.
//!
//! Every file in `tests/fixtures/evtx-normalize` holds the complete expected output for one
//! synthetic log. `changes.json` names a reason for each change to them: this test fails when a
//! fixture differs from the last recorded digest, so an expectation cannot change unexplained.
//!
//! To change expectations on purpose:
//! `EVTX_FIXTURE_REASON="why" cargo test -p hideeyesaw-artifact-intake --test evtx_regression`

mod support;

use hideeyesaw_artifact_intake::normalize::{
    EvtxParseResult, ExportError, ExportFormat, OffsetStatus, ParseConfig, ReferenceStatus,
    SourceReference, ORDERING_VERSION, PARSER_VERSION,
};
use hideeyesaw_artifact_intake::sha256_hex;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::PathBuf;
use support::events::{
    config, el, export_request, file, frames, limited, rec, text, u16v, Desk, Rec, V,
};
use support::{seal_evtx, EVENT_TIME};

const FIXED_ID: &str = "00000000-0000-7000-8000-000000000000";
const FIXED_TIME: &str = "2026-01-01T00:00:00Z";

struct Fixture {
    id: &'static str,
    description: &'static str,
    status: &'static str,
    /// Records, failed, skipped.
    counts: (u64, u64, u64),
    bytes: Vec<u8>,
    config: ParseConfig,
    /// Models a source without byte offsets or raw records. EVTX framing always has both.
    adjust: Option<fn(&mut EvtxParseResult)>,
}

fn fixture(
    id: &'static str,
    description: &'static str,
    status: &'static str,
    counts: (u64, u64, u64),
    bytes: Vec<u8>,
) -> Fixture {
    Fixture {
        id,
        description,
        status,
        counts,
        bytes,
        config: config(),
        adjust: None,
    }
}

fn with(id: u64, change: impl FnOnce(&mut Rec)) -> Rec {
    let mut record = rec(id);
    change(&mut record);
    record
}

/// Damage the second of three records at `offset` from its start.
fn damaged(offset: usize, value: &[u8]) -> Vec<u8> {
    let mut bytes = file(&[rec(1), rec(2), rec(3)]);
    let at = frames(&bytes)[1].0 + offset;
    bytes[at..at + value.len()].copy_from_slice(value);
    seal_evtx(&mut bytes);
    bytes
}

fn without_offset(result: &mut EvtxParseResult) {
    for event in &mut result.records {
        let old = &event.source_reference;
        let reference = SourceReference::non_byte_fallback(
            &old.source_artifact_id,
            &old.source_sha256,
            old.source_channel.clone(),
            old.record_id.clone(),
            old.raw_record_hash.clone(),
            &old.parser_version,
            &old.normalization_version,
            old.parser_sequence,
            "the source does not expose byte offsets",
        );
        event.source_offset = None;
        event.source_length = None;
        event.offset_status = reference.offset_status;
        event
            .offset_unavailable_reason
            .clone_from(&reference.offset_unavailable_reason);
        event.raw_record_reference = reference.raw_record_reference_string();
        event.source_reference = reference;
    }
}

fn with_invalid_offset(result: &mut EvtxParseResult) {
    for event in &mut result.records {
        event.offset_status = OffsetStatus::Invalid;
        event.source_reference.offset_status = OffsetStatus::Invalid;
        event.source_reference.reference_status = ReferenceStatus::Invalid;
    }
}

fn without_hash(result: &mut EvtxParseResult) {
    for event in &mut result.records {
        event.raw_record_hash = None;
        event.source_reference.raw_record_hash = None;
    }
}

#[allow(clippy::too_many_lines)]
fn fixtures() -> Vec<Fixture> {
    let data =
        |value: V| vec![el("EventData").add(el("Data").at("Name", text("Value")).val(value))];
    let message = "Long rendered message. ".repeat(80);
    let mut unsupported = file(&[rec(1)]);
    unsupported[38] = 4;
    seal_evtx(&mut unsupported);
    let mut truncated = file(&[rec(1), rec(2)]);
    truncated.truncate(frames(&truncated)[1].0 + 20);
    let one = |record: Rec| file(&[record]);
    vec![
        fixture(
            "single-event",
            "One valid event.",
            "complete",
            (1, 0, 0),
            one(rec(1)),
        ),
        fixture(
            "multiple-events",
            "Three valid events in one chunk.",
            "complete",
            (3, 0, 0),
            file(&[rec(1), rec(2), rec(3)]),
        ),
        fixture(
            "multiple-channels",
            "Channels sort by name, whatever order the records are in.",
            "complete",
            (3, 0, 0),
            file(&[
                with(1, |r| r.channel = Some(text("System"))),
                with(2, |r| r.channel = Some(text("Application"))),
                with(3, |r| r.channel = Some(text("Security"))),
            ]),
        ),
        fixture(
            "multiple-providers",
            "Two providers in one channel.",
            "complete",
            (2, 0, 0),
            file(&[rec(1), with(2, |r| r.provider = "HideEyeSaw-Second")]),
        ),
        fixture(
            "event-levels",
            "Levels 1 to 5.",
            "complete",
            (5, 0, 0),
            file(&[1_u8, 2, 3, 4, 5].map(|n| with(n.into(), |r| r.level = n))),
        ),
        fixture(
            "event-ids",
            "Different event IDs, including zero.",
            "complete",
            (3, 0, 0),
            file(&[
                with(1, |r| r.event_id = 0),
                with(2, |r| r.event_id = 1),
                with(3, |r| r.event_id = 65_535),
            ]),
        ),
        fixture(
            "record-ids",
            "Record IDs above 32 bits are kept exactly.",
            "complete",
            (2, 0, 0),
            file(&[
                with(4_294_967_296, |r| r.time = EVENT_TIME),
                with(4_294_967_297, |r| r.time = EVENT_TIME),
            ]),
        ),
        fixture(
            "missing-optional-fields",
            "No channel: the field is null and a warning says so.",
            "complete",
            (1, 0, 0),
            one(with(1, |r| r.channel = None)),
        ),
        fixture(
            "unicode-data",
            "Text outside ASCII and outside the basic plane.",
            "complete",
            (1, 0, 0),
            one(rec(1).data(data(text("Grüße 日本語 \u{1f512} \u{202e}")))),
        ),
        fixture(
            "binary-data",
            "Binary values are kept as hexadecimal.",
            "complete",
            (1, 0, 0),
            one(rec(1).data(data(V(0x0e, vec![0, 1, 0xfe, 0xff])))),
        ),
        fixture(
            "long-rendered-message",
            "A long message within the limit is kept whole.",
            "complete",
            (1, 0, 0),
            one(rec(1).data(vec![
                el("RenderingInfo").add(el("Message").val(text(&message)))
            ])),
        ),
        fixture(
            "empty-event-data",
            "Empty EventData yields no fields; an empty Data element yields a null one.",
            "complete",
            (2, 0, 0),
            file(&[
                rec(1).data(vec![el("EventData")]),
                rec(2).data(vec![
                    el("EventData").add(el("Data").at("Name", text("Empty")))
                ]),
            ]),
        ),
        fixture(
            "out-of-order-timestamps",
            "Later records with earlier times keep their file order.",
            "complete",
            (2, 0, 0),
            file(&[
                with(1, |r| r.time = EVENT_TIME + 10_000_000),
                with(2, |r| r.time = EVENT_TIME),
            ]),
        ),
        fixture(
            "record-id-gaps",
            "Gaps in record IDs are not failures.",
            "complete",
            (3, 0, 0),
            file(&[rec(1), rec(5), rec(900)]),
        ),
        fixture(
            "record-id-rollover",
            "The record ID starts again after its largest value.",
            "complete",
            (2, 0, 0),
            file(&[
                with(u64::MAX, |r| r.time = EVENT_TIME),
                with(1, |r| r.time = EVENT_TIME + 1),
            ]),
        ),
        fixture(
            "duplicate-looking-events",
            "Identical records get different normalized IDs.",
            "complete",
            (2, 0, 0),
            file(&[rec(7), rec(7)]),
        ),
        fixture(
            "unknown-provider",
            "A provider this project has no knowledge of is kept as written.",
            "complete",
            (1, 0, 0),
            one(with(1, |r| r.provider = "Unknown-Provider-{?}")),
        ),
        fixture(
            "unknown-event-id",
            "An event ID with no known meaning is kept, with its fields.",
            "complete",
            (1, 0, 0),
            one(with(1, |r| {
                r.event_id = 54_321;
                r.data = vec![el("UserData").add(el("Custom").add(el("Code").val(u16v(9))))];
            })),
        ),
        fixture(
            "invalid-record-length",
            "A record length that runs past the chunk ends that chunk.",
            "partial",
            (2, 1, 0),
            damaged(4, &[0xff, 0xff]),
        ),
        fixture(
            "truncated-record",
            "The file ends inside its second record.",
            "failed",
            (0, 0, 0),
            truncated,
        ),
        fixture(
            "corrupted-record",
            "A damaged record header ends that chunk.",
            "partial",
            (2, 1, 0),
            damaged(0, &[0xff, 0xff]),
        ),
        fixture(
            "invalid-timestamp",
            "A time outside the FILETIME range keeps its original ticks.",
            "complete",
            (1, 0, 0),
            one(with(1, |r| r.time = u64::MAX)),
        ),
        fixture(
            "unsupported-version",
            "EVTX version 4 is refused.",
            "failed",
            (0, 0, 0),
            unsupported,
        ),
        fixture(
            "partial-parse",
            "One record cannot be decoded; those around it are kept.",
            "partial",
            (3, 1, 0),
            damaged(24, &[0x3f]),
        ),
        Fixture {
            config: limited(|limits| limits.max_record_count = 2),
            ..fixture(
                "resource-limit",
                "Parsing stops at the configured record count.",
                "resource_limited",
                (2, 0, 0),
                file(&[rec(1), rec(2), rec(3)]),
            )
        },
        Fixture {
            adjust: Some(without_offset),
            ..fixture(
                "offset-unavailable",
                "Without byte offsets the reference is labeled as non-byte.",
                "complete",
                (2, 0, 0),
                file(&[rec(10), rec(9)]),
            )
        },
        Fixture {
            adjust: Some(with_invalid_offset),
            ..fixture(
                "offset-invalid",
                "An event whose offset failed validation is not exported.",
                "complete",
                (1, 0, 0),
                one(rec(1)),
            )
        },
        Fixture {
            adjust: Some(without_hash),
            ..fixture(
                "raw-hash-unavailable",
                "A missing raw-record hash is null, never invented.",
                "complete",
                (1, 0, 0),
                one(rec(1)),
            )
        },
    ]
}

/// Replace what differs between two runs: generated ids and clock times.
fn stable(value: &mut Value, parse_id: &str) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                match key.as_str() {
                    "error_id" => *value = json!(FIXED_ID),
                    "created_at" | "completed_at" => *value = json!(FIXED_TIME),
                    _ => stable(value, parse_id),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| stable(item, parse_id)),
        Value::String(text) if text == parse_id => *text = FIXED_ID.into(),
        _ => {}
    }
}

fn observe(fixture: &Fixture) -> Value {
    let id = fixture.id;
    let desk = Desk::new();
    let original = fixture.bytes.clone();
    let mut parse = desk.parse(&fixture.bytes, &fixture.config);
    assert!(fixture.bytes == original, "{id}: source bytes changed");
    assert_eq!(
        parse.parse_status.as_str(),
        fixture.status,
        "{id}: {:?}",
        parse.errors
    );
    assert_eq!(
        (
            parse.record_count,
            parse.failed_record_count,
            parse.skipped_record_count
        ),
        fixture.counts,
        "{id}"
    );
    if let Some(adjust) = fixture.adjust {
        adjust(&mut parse);
    }
    let export = |format| desk.export(&parse, &export_request(format));
    let json = |text: &str| -> Value {
        let mut value = serde_json::from_str(text).unwrap();
        stable(&mut value, &parse.parse_request_id);
        value
    };

    let mut seen = Map::new();
    seen.insert("id".into(), json!(id));
    seen.insert("description".into(), json!(fixture.description));
    seen.insert("source_sha256".into(), json!(sha256_hex(&fixture.bytes)));
    seen.insert("parser_version".into(), json!(PARSER_VERSION));
    seen.insert("ordering_version".into(), json!(ORDERING_VERSION));
    let summary = json(&export(ExportFormat::ParseSummary).err_free(id));
    seen.insert("summary".into(), summary["summary"].clone());
    let errors = json(&export(ExportFormat::Errors).err_free(id));
    assert_eq!(errors["errors"], summary["summary"]["errors"], "{id}");

    match export(ExportFormat::JsonArray) {
        Err(ExportError::Failed(error)) => {
            seen.insert("export_error".into(), json!(error.error_code));
            for format in [ExportFormat::JsonLines, ExportFormat::Csv] {
                assert!(export(format).is_err(), "{id}");
            }
        }
        array => {
            let array = json(&array.err_free(id));
            let lines = export(ExportFormat::JsonLines).err_free(id);
            let mut lines: Vec<Value> = lines.lines().map(json).collect();
            let header = lines.remove(0);
            assert_eq!(
                json!(lines),
                array["events"],
                "{id}: JSON Lines differ from JSON"
            );
            assert_eq!(
                header["export"]["counts"], array["export"]["counts"],
                "{id}"
            );
            let csv = export(ExportFormat::Csv).err_free(id);
            seen.insert("export".into(), array["export"].clone());
            seen.insert("events".into(), array["events"].clone());
            seen.insert("csv".into(), json!(csv.lines().collect::<Vec<_>>()));
        }
    }
    Value::Object(seen)
}

trait ErrFree {
    fn err_free(self, id: &str) -> String;
}

impl<T> ErrFree for Result<(String, T), ExportError> {
    fn err_free(self, id: &str) -> String {
        self.unwrap_or_else(|err| panic!("{id}: {err}")).0
    }
}

fn pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    text
}

#[test]
fn output_matches_the_reviewed_fixtures() {
    let root =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/evtx-normalize");
    let log = root.join("changes.json");
    let reason = std::env::var("EVTX_FIXTURE_REASON").ok();
    let mut names = Vec::new();
    let mut digests = String::new();
    for fixture in fixtures() {
        let path = root.join(format!("{}.json", fixture.id));
        let seen = pretty(&observe(&fixture));
        if reason.is_some() {
            fs::create_dir_all(&root).unwrap();
            fs::write(&path, &seen).unwrap();
        }
        let expected = fs::read_to_string(&path).unwrap_or_default();
        if let Some((line, (old, new))) = expected
            .lines()
            .zip(seen.lines())
            .enumerate()
            .find(|(_, (old, new))| old != new)
        {
            panic!(
                "{} line {}:\n  expected {old}\n  got      {new}",
                fixture.id,
                line + 1
            );
        }
        assert_eq!(expected, seen, "{}", fixture.id);
        names.push(format!("{}.json", fixture.id));
        digests.push_str(&sha256_hex(expected.as_bytes()));
    }
    let digest = sha256_hex(digests.as_bytes());

    let mut changes: Vec<Value> = fs::read_to_string(&log)
        .map(|text| serde_json::from_str(&text).unwrap())
        .unwrap_or_default();
    let recorded = |changes: &[Value]| changes.last().is_some_and(|c| c["digest"] == json!(digest));
    if let Some(reason) = reason.filter(|_| !recorded(&changes)) {
        assert!(!reason.trim().is_empty(), "a fixture change needs a reason");
        changes.push(json!({ "digest": digest, "reason": reason, "review": "pending" }));
        fs::write(&log, pretty(&json!(changes))).unwrap();
    }
    assert!(
        recorded(&changes),
        "the fixtures changed without an entry in changes.json"
    );
    for change in &changes {
        for key in ["reason", "review"] {
            assert!(!change[key].as_str().unwrap_or_default().trim().is_empty());
        }
    }

    names.push("changes.json".into());
    names.sort();
    let mut present: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    present.sort();
    assert_eq!(
        present, names,
        "fixture files and fixture definitions must match"
    );
}
