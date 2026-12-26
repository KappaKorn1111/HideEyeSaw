//! Hostile and boundary inputs for every intake format. Content is synthetic and
//! only ever treated as data.

mod support;

use hideeyesaw_artifact_intake::concurrency::IntakeJobPermit;
use hideeyesaw_artifact_intake::formats::csv::neutralize_for_export;
use hideeyesaw_artifact_intake::formats::{evtx::parse_evtx, ParseContext};
use hideeyesaw_artifact_intake::{
    base_manifest, types::DetectedFormat, IntakeBundle, IntakeLimits, ManifestKind,
    QuarantineReason, SourceType, ValidationStatus,
};
use serde_json::{json, Map};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;
use support::evtx::{self, Event};
use support::{
    assert_accepted, assert_quarantined, assert_rejected, find_signature, has_warning, limits_with,
    set_unix_mode, zip_bytes, zip_with, Lab,
};
use zip::unstable::write::FileOptionsExt;
use zip::write::FileOptions;
use zip::CompressionMethod::{Deflated, Stored};

// -------------------- EVTX --------------------

#[test]
fn evtx_extracts_every_documented_field() {
    let events = [
        Event::default(),
        Event {
            record_id: 2,
            provider: "Second-Provider",
            channel: "Security",
            event_id: 1,
            level: None,
            ..Event::default()
        },
    ];
    let bundle = Lab::new().file("log.evtx", &evtx::build(&events));
    assert_accepted(&bundle);
    assert_eq!(bundle.result.validation_status, ValidationStatus::Passed);
    assert_eq!(bundle.manifest.format_metadata["record_count"], json!(2));

    let first = &bundle.records[0];
    for (field, expected) in [
        ("record_id", json!(1)),
        ("timestamp", json!("2020-01-01T00:00:00.123456700Z")),
        ("provider", json!("Synthetic-Provider")),
        ("channel", json!("Synthetic/Operational")),
        ("event_id", json!(4_624)),
        ("level", json!(4)),
    ] {
        assert_eq!(first[field], expected, "{field}");
        assert_eq!(first[&format!("{field}_status")], "extracted", "{field}");
    }
    assert_eq!(first["unsupported_fields"], json!(["event_data"]));
    assert_eq!(first["raw_source_offset"], json!(evtx::FIRST_RECORD));

    // The second record only references the template defined by the first.
    let second = &bundle.records[1];
    assert_eq!(second["provider"], "Second-Provider");
    assert_eq!(second["channel"], "Security");
    assert_eq!(second["event_id"], json!(1));
    assert_eq!(second["level"], json!(null));
    assert_eq!(second["level_status"], "unavailable");
}

#[test]
fn evtx_structural_corruption_is_quarantined() {
    use evtx::{put, CHUNK_SIZE, FILE_HEADER_BLOCK as CHUNK, FIRST_RECORD};
    type Damage = fn(&mut Vec<u8>);
    let cases: [(&str, Damage); 11] = [
        ("header truncated", |b| b.truncate(100)),
        ("header size", |b| put(b, 0x20, &64_u32.to_le_bytes())),
        ("major version", |b| put(b, 0x26, &9_u16.to_le_bytes())),
        ("first chunk offset", |b| put(b, 0x28, &8_u16.to_le_bytes())),
        ("chunk magic", |b| b[CHUNK] = b'X'),
        ("chunk truncated", |b| b.truncate(CHUNK + CHUNK_SIZE - 1)),
        ("free-space offset", |b| {
            put(b, CHUNK + 0x30, &u32::MAX.to_le_bytes());
        }),
        ("record magic", |b| b[FIRST_RECORD] = b'X'),
        ("record too short", |b| {
            put(b, FIRST_RECORD + 4, &8_u32.to_le_bytes());
        }),
        ("record too long", |b| {
            put(b, FIRST_RECORD + 4, &u32::MAX.to_le_bytes());
        }),
        ("record trailing size", |b| {
            let size = u32::from_le_bytes(b[FIRST_RECORD + 4..][..4].try_into().unwrap());
            put(b, FIRST_RECORD + size as usize - 4, &[0; 4]);
        }),
    ];
    for (name, damage) in cases {
        let mut bytes = evtx::build(&[Event::default()]);
        damage(&mut bytes);
        if bytes.len() == CHUNK + CHUNK_SIZE {
            evtx::seal(&mut bytes);
        }
        let bundle = Lab::new().file("log.evtx", &bytes);
        println!("{name}: {:?}", bundle.result.errors);
        assert_quarantined(&bundle, QuarantineReason::MalformedEvtx);
    }
}

#[test]
fn evtx_checksum_mismatch_marks_fields_unverified() {
    let mut bytes = evtx::build(&[Event::default()]);
    bytes[evtx::FIRST_RECORD + 8] = 7;
    let bundle = Lab::new().file("log.evtx", &bytes);
    assert_accepted(&bundle);
    assert!(has_warning(&bundle, "failed checksum verification"));
    assert!(has_warning(
        &bundle,
        "disagree with their own EventRecordID"
    ));
    assert_eq!(bundle.records[0]["provider_status"], "unverified");
    assert_eq!(
        bundle.records[0]["unverified_fields"],
        json!([
            "record_id",
            "timestamp",
            "channel",
            "provider",
            "event_id",
            "level"
        ])
    );
}

#[test]
fn evtx_undecodable_binxml_is_labelled_not_invented() {
    let mut bytes = evtx::build(&[Event::default()]);
    // Point the template instance outside the chunk.
    evtx::put(
        &mut bytes,
        evtx::FIRST_RECORD + 24 + 10,
        &u32::MAX.to_le_bytes(),
    );
    evtx::seal(&mut bytes);
    let bundle = Lab::new().file("log.evtx", &bytes);
    assert_accepted(&bundle);
    assert!(has_warning(&bundle, "could not be fully decoded"));
    let record = &bundle.records[0];
    for field in ["channel", "provider", "event_id", "level"] {
        assert_eq!(record[field], json!(null), "{field}");
        assert_eq!(record[&format!("{field}_status")], "unsupported");
    }
    assert_eq!(record["record_id"], json!(1));
    assert_eq!(record["decode_error"], "BinXml offset outside chunk");
}

#[test]
fn evtx_single_byte_damage_never_panics() {
    let good = evtx::build(&[Event::default(), Event::default()]);
    let limits = IntakeLimits::production();
    let end = evtx::FIRST_RECORD + 1_200;
    for at in (evtx::FIRST_RECORD..end).step_by(3) {
        for value in [0x00, 0x7f, 0xff] {
            let mut bytes = good.clone();
            bytes[at] = value;
            let context = ParseContext::new(&limits, Path::new("unused"), Instant::now());
            let manifest = base_manifest(
                "id",
                "ref",
                "file",
                "case",
                "f",
                "f",
                DetectedFormat::Evtx,
                None,
                0,
                None,
                None,
                Map::new(),
                ManifestKind::EvtxFile,
            );
            if let Ok(outcome) = parse_evtx(&bytes, manifest, &context) {
                assert_eq!(outcome.records.len(), 2);
            }
        }
    }
}

// -------------------- ZIP --------------------

#[test]
fn zip_link_and_device_entries_are_quarantined() {
    for (mode, reason) in [
        (0o120_777, QuarantineReason::UnsafeSymlink),
        (0o020_666, QuarantineReason::SpecialFile),
        (0o060_660, QuarantineReason::SpecialFile),
        (0o010_644, QuarantineReason::SpecialFile),
        (0o140_755, QuarantineReason::SpecialFile),
    ] {
        let mut bytes = zip_bytes(&[("entry", b"/etc/passwd")], Stored);
        set_unix_mode(&mut bytes, mode);
        assert_quarantined(&Lab::new().file("a.zip", &bytes), reason);
    }
}

#[test]
fn zip_escaping_names_are_quarantined_and_never_written() {
    for name in [
        "../escape.txt",
        "a/../../escape.txt",
        "..\\escape.txt",
        "/etc/escape",
        "\\\\server\\share\\escape",
        "//server/share/escape",
        "C:\\escape",
    ] {
        let lab = Lab::new();
        let bundle = lab.file("a.zip", &zip_bytes(&[(name, b"x")], Stored));
        assert_quarantined(&bundle, QuarantineReason::PathTraversal);
        assert!(!lab.dir.path().join("escape.txt").exists());
        assert!(!lab.config.temp_root.join("escape.txt").exists());
    }
}

#[test]
fn zip_duplicate_normalized_names_are_quarantined() {
    let bytes = zip_bytes(&[("a.txt", b"1"), ("./a.txt", b"2")], Stored);
    assert_quarantined(
        &Lab::new().file("a.zip", &bytes),
        QuarantineReason::SuspiciousStructure,
    );
}

#[test]
fn zip_encrypted_entries_need_authorization_and_are_never_hashed() {
    let options = FileOptions::default().with_deprecated_encryption(b"synthetic");
    let bytes = zip_with(&[("secret.txt", b"hidden")], options);
    let lab = Lab::new();
    assert_quarantined(
        &lab.file("a.zip", &bytes),
        QuarantineReason::EncryptedArchive,
    );

    let path = lab.write("a.zip", &bytes);
    let mut request = lab.request(SourceType::Archive, &path);
    request.authorization.allow_encrypted_archives = true;
    let bundle = lab.run(&request);
    assert_accepted(&bundle);
    assert!(has_warning(&bundle, "not inspected"));
    let child = &bundle.manifest.child_entries[0];
    assert_eq!(child.normalized_member_path, "secret.txt");
    assert!(child.member_sha256.is_none());
    assert_eq!(child.measured_member_size, 0);
}

#[test]
fn zip_compression_bomb_is_quarantined_even_with_a_false_declared_size() {
    let zeros = vec![0_u8; 8 * 1024 * 1024];
    let honest = zip_bytes(&[("bomb.bin", &zeros)], Deflated);
    let bundle = Lab::new().file("bomb.zip", &honest);
    assert_quarantined(&bundle, QuarantineReason::CompressionBomb);
    assert_eq!(
        bundle.result.triggered_limit.as_deref(),
        Some("max_zip_compression_ratio")
    );

    let mut lying = honest;
    let central = find_signature(&lying, b"PK\x01\x02");
    lying[central + 24..central + 28].copy_from_slice(&16_u32.to_le_bytes());
    lying[22..26].copy_from_slice(&16_u32.to_le_bytes());
    assert_quarantined(
        &Lab::new().file("bomb.zip", &lying),
        QuarantineReason::CompressionBomb,
    );
}

#[test]
fn zip_uncompressed_size_limits_apply_per_entry_and_in_total() {
    let bytes = zip_bytes(&[("a", &[1; 600]), ("b", &[2; 600])], Stored);
    for (limit, value) in [
        ("max_zip_entry_uncompressed_bytes", 599),
        ("max_zip_uncompressed_size_bytes", 1_199),
    ] {
        let mut lab = Lab::new();
        lab.config.limits = limits_with(limit, value);
        let bundle = lab.file("a.zip", &bytes);
        assert_quarantined(&bundle, QuarantineReason::SizeLimitExceeded);
        assert_eq!(bundle.result.triggered_limit.as_deref(), Some(limit));
    }
}

#[test]
fn zip_damaged_central_directory_is_quarantined() {
    let good = zip_bytes(&[("a.txt", b"content")], Stored);
    let mut signature = good.clone();
    let central = find_signature(&good, b"PK\x01\x02");
    signature[central] = b'X';
    let mut offset = good.clone();
    let end = find_signature(&good, b"PK\x05\x06");
    offset[end + 16..end + 20].copy_from_slice(&0x7fff_ffff_u32.to_le_bytes());
    let truncated = good[..end].to_vec();
    for bytes in [signature, offset, truncated] {
        assert_quarantined(
            &Lab::new().file("a.zip", &bytes),
            QuarantineReason::MalformedZip,
        );
    }
}

#[test]
fn zip_corrupted_member_content_is_quarantined() {
    let mut bytes = zip_bytes(&[("a.txt", b"unique-content")], Stored);
    let at = bytes.windows(6).position(|w| w == b"unique").unwrap();
    bytes[at] = b'X';
    assert_quarantined(
        &Lab::new().file("a.zip", &bytes),
        QuarantineReason::MalformedZip,
    );
}

#[test]
fn zip_declared_entry_count_is_checked_before_the_archive_is_opened() {
    let mut bytes = zip_bytes(&[("a.txt", b"x")], Stored);
    let end = find_signature(&bytes, b"PK\x05\x06");
    bytes[end + 8..end + 12].copy_from_slice(&[0xfe, 0xff, 0xfe, 0xff]);
    let bundle = Lab::new().file("a.zip", &bytes);
    assert_quarantined(&bundle, QuarantineReason::EntryLimitExceeded);
}

#[test]
fn zip_invalid_utf8_name_is_quarantined() {
    let mut bytes = zip_bytes(&[("\u{e9}.txt", b"x")], Stored);
    let mut patched = 0;
    for at in 0..bytes.len() - 1 {
        if bytes[at..at + 2] == [0xc3, 0xa9] {
            bytes[at + 1] = 0x28;
            patched += 1;
        }
    }
    assert_eq!(patched, 2, "local and central names");
    assert_quarantined(
        &Lab::new().file("a.zip", &bytes),
        QuarantineReason::InvalidEncoding,
    );
}

// -------------------- XML --------------------

#[test]
fn xml_policy_and_structure_violations_have_distinct_reasons() {
    use QuarantineReason as R;
    let cases: [(&str, &[u8], R); 17] = [
        ("invalid UTF-8", b"<a>\xff\xfe</a>", R::InvalidEncoding),
        (
            "other declared encoding",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>",
            R::InvalidEncoding,
        ),
        ("undeclared element prefix", b"<x:a/>", R::MalformedXml),
        (
            "undeclared attribute prefix",
            b"<a x:b=\"1\"/>",
            R::MalformedXml,
        ),
        ("undefined entity", b"<a>&nope;</a>", R::MalformedXml),
        ("unterminated entity", b"<a>&amp</a>", R::MalformedXml),
        (
            "undefined entity in attribute",
            b"<a b=\"&nope;\"/>",
            R::MalformedXml,
        ),
        ("mismatched end", b"<a><b></a></b>", R::MalformedXml),
        ("unclosed", b"<a><b></b>", R::MalformedXml),
        ("two roots", b"<a/><b/>", R::MalformedXml),
        (
            "duplicate attribute",
            b"<a b=\"1\" b=\"2\"/>",
            R::MalformedXml,
        ),
        (
            "external entity",
            b"<!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>",
            R::ExternalEntityPolicyViolation,
        ),
        (
            "internal entity expansion",
            b"<!DOCTYPE a [<!ENTITY x \"xxxx\">]><a>&x;</a>",
            R::ExternalEntityPolicyViolation,
        ),
        (
            "external DTD",
            b"<!DOCTYPE a SYSTEM \"http://example.invalid/a.dtd\"><a/>",
            R::ExternalDtdPolicyViolation,
        ),
        (
            "schema location",
            b"<a xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:schemaLocation=\"u a.xsd\"/>",
            R::UnsafeExternalReference,
        ),
        (
            "URL on a self-closing element",
            b"<a><b src=\"http://example.invalid/\"/></a>",
            R::UnsafeExternalReference,
        ),
        (
            "XInclude",
            b"<a xmlns:i=\"http://www.w3.org/2001/XInclude\"><i:include href=\"f\"/></a>",
            R::UnsafeExternalReference,
        ),
    ];
    for (name, content, reason) in cases {
        let bundle = Lab::new().file("a.xml", content);
        println!("{name}: {:?}", bundle.result.errors);
        assert_quarantined(&bundle, reason);
    }
}

#[test]
fn xml_declared_namespaces_and_builtin_entities_are_accepted() {
    let bundle = Lab::new().file(
        "a.xml",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a xmlns=\"http://example.invalid/ns\" xmlns:p=\"urn:p\"><p:b p:c=\"1\">&lt;&#65;</p:b></a>\n",
    );
    assert_accepted(&bundle);
    assert_eq!(bundle.manifest.format_metadata["element_count"], json!(2));
    assert_eq!(bundle.records[1]["element"], "p:b");
}

// -------------------- CSV --------------------

#[test]
fn csv_inconsistent_columns_are_kept_and_reported() {
    let bundle = Lab::new().file("a.csv", b"a,b\n1,2\n3\n4,5,6\n");
    assert_accepted(&bundle);
    assert_eq!(
        bundle.result.validation_status,
        ValidationStatus::PassedWithWarnings
    );
    assert_eq!(
        bundle.manifest.format_metadata["inconsistent_rows"],
        json!(2)
    );
    assert!(has_warning(&bundle, "row 2: expected 2, got 1"));
    assert!(has_warning(&bundle, "row 3: expected 2, got 3"));
    assert_eq!(bundle.records[2]["col_2"], "6");
}

#[test]
fn csv_repeated_headers_do_not_drop_values() {
    let bundle = Lab::new().file("a.csv", b"x,x\nfirst,second\n");
    assert_accepted(&bundle);
    assert_eq!(bundle.records[0]["x"], "first");
    assert_eq!(bundle.records[0]["x#1"], "second");
    assert!(has_warning(&bundle, "repeated CSV header"));
}

#[test]
fn csv_invalid_encoding_and_unclosed_quote_are_quarantined() {
    let mut invalid = b"name,value\n".repeat(20);
    invalid.extend(b"bad,\xff\n");
    assert_quarantined(
        &Lab::new().file("a.csv", &invalid),
        QuarantineReason::InvalidEncoding,
    );
    assert_quarantined(
        &Lab::new().file("a.csv", b"a,b\n\"open,2\n"),
        QuarantineReason::MalformedCsv,
    );
}

#[test]
fn csv_formulas_are_neutralized_only_on_export() {
    let bundle = Lab::new().file("a.csv", b"cell,n\n=CMD(),-42\n");
    assert_accepted(&bundle);
    assert_eq!(bundle.records[0]["cell"], "=CMD()");
    assert_eq!(bundle.records[0]["n"], "-42");
    assert!(has_warning(&bundle, "formula"));
    assert_eq!(neutralize_for_export("=CMD()"), "'=CMD()");
    assert_eq!(neutralize_for_export("-42"), "-42");
}

// -------------------- Limits --------------------

/// `(limit, size of the input in that limit's unit, runner)`.
type Boundary = (&'static str, u64, Box<dyn Fn(&Lab) -> IntakeBundle>);

fn file_case(limit: &'static str, size: u64, name: &'static str, content: Vec<u8>) -> Boundary {
    (limit, size, Box::new(move |lab| lab.file(name, &content)))
}

fn tree_case(limit: &'static str, size: u64, files: &'static [(&str, &[u8])]) -> Boundary {
    (
        limit,
        size,
        Box::new(move |lab| {
            for (name, content) in files {
                lab.write(name, content);
            }
            lab.directory(&lab.root())
        }),
    )
}

/// Each input is accepted when the limit equals its size and refused, naming the
/// limit, when the limit is one lower.
#[test]
fn every_limit_is_inclusive_and_named_when_exceeded() {
    let archive = zip_bytes(&[("a/b/c.bin", &[7; 300]), ("d.bin", &[8; 200])], Stored);
    let archive_size = archive.len() as u64;
    let zeros = [0_u8; 5_000];
    let deflated = zip_bytes(&[("z", &zeros)], Deflated);
    let central = find_signature(&deflated, b"PK\x01\x02");
    let compressed = u32::from_le_bytes(deflated[central + 20..][..4].try_into().unwrap());
    let ratio = u64::from(5_000_u32.div_ceil(compressed));
    let events: Vec<Event<'_>> = (1..=3)
        .map(|record_id| Event {
            record_id,
            ..Event::default()
        })
        .collect();
    let zip = |limit, size| file_case(limit, size, "a.zip", archive.clone());
    let json = |limit, size, text: &str| file_case(limit, size, "a.json", text.into());
    let xml = |limit, size, text: &str| file_case(limit, size, "a.xml", text.into());
    let csv = |limit, size| file_case(limit, size, "a.csv", b"ab,c\n1,2345\n3,4\n".to_vec());

    let cases = [
        json("max_file_size_bytes", 7, r#"{"a":1}"#),
        json("max_json_nesting_depth", 3, r#"{"a":[[1]]}"#),
        json("max_json_object_key_count", 2, r#"{"a":1,"b":2}"#),
        json("max_json_array_length", 3, "[1,2,3]"),
        json("max_json_string_length", 5, r#"["hello"]"#),
        xml("max_xml_nesting_depth", 3, "<a><b><c/></b></a>"),
        xml("max_xml_element_count", 3, "<a><b/><c/></a>"),
        xml("max_xml_attribute_count", 2, r#"<a b="1" c="2"/>"#),
        xml("max_xml_text_node_size", 5, "<a>hello</a>"),
        csv("max_csv_row_count", 2),
        csv("max_csv_column_count", 2),
        csv("max_csv_field_length", 4),
        file_case("max_evtx_record_count", 3, "a.evtx", evtx::build(&events)),
        zip("max_zip_archive_size_bytes", archive_size),
        zip("max_memory_bytes", archive_size),
        zip("max_zip_entry_count", 2),
        zip("max_zip_uncompressed_size_bytes", 500),
        zip("max_temporary_storage_bytes", 500),
        zip("max_zip_entry_uncompressed_bytes", 300),
        zip("max_zip_path_depth", 3),
        zip("max_manifest_entry_count", 2),
        file_case("max_zip_compression_ratio", ratio, "a.zip", deflated),
        tree_case(
            "max_total_intake_size_bytes",
            5,
            &[("a", b"12"), ("b", b"345")],
        ),
        tree_case("max_directory_file_count", 2, &[("a", b"1"), ("b", b"2")]),
        tree_case("max_directory_recursion_depth", 2, &[("a/b/c", b"1")]),
        tree_case("max_manifest_entry_count", 2, &[("a", b"1"), ("b", b"2")]),
        tree_case("max_file_size_bytes", 3, &[("a", b"123")]),
    ];

    let mut covered = BTreeSet::from([
        // Covered by the two tests below.
        "max_processing_time_seconds".to_string(),
        "max_concurrent_intake_jobs".to_string(),
    ]);
    for (limit, size, run) in cases {
        covered.insert(limit.to_string());
        for (value, accepted) in [(size, true), (size - 1, false)] {
            let mut lab = Lab::new();
            lab.config.limits = limits_with(limit, value);
            let bundle = run(&lab);
            println!("{limit}={value}: {:?}", bundle.result.errors);
            if accepted {
                assert_accepted(&bundle);
            } else {
                assert!(bundle.result.quarantine_reason.is_some(), "{limit}");
                assert_eq!(bundle.result.triggered_limit.as_deref(), Some(limit));
            }
        }
    }
    let limits = serde_json::to_value(IntakeLimits::production()).unwrap();
    let all: BTreeSet<String> = limits.as_object().unwrap().keys().cloned().collect();
    assert_eq!(covered, all, "every configured limit needs a boundary case");
}

#[test]
fn processing_time_limit_stops_parsing_and_quarantines_captured_content() {
    let limits = limits_with("max_processing_time_seconds", 0);
    let context = ParseContext::new(&limits, Path::new("unused"), Instant::now());
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert!(context.check_timeout().is_err());

    let mut lab = Lab::new();
    lab.config.limits = limits;
    let bundle = lab.file("a.json", b"{}");
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::ProcessingTimeout)
    );
    assert_eq!(
        bundle.result.triggered_limit.as_deref(),
        Some("max_processing_time_seconds")
    );
}

#[test]
fn concurrent_job_limit_refuses_only_the_job_over_the_limit() {
    let mut lab = Lab::new();
    lab.config.limits = limits_with("max_concurrent_intake_jobs", 2);
    let slots = lab.config.temp_root.join(".intake-slots");
    let first = IntakeJobPermit::acquire(&slots, &lab.config.limits).unwrap();
    assert_accepted(&lab.file("a.json", b"{}"));

    let second = IntakeJobPermit::acquire(&slots, &lab.config.limits).unwrap();
    let refused = lab.file("a.json", b"{}");
    assert_rejected(&refused, QuarantineReason::EntryLimitExceeded);
    assert_eq!(
        refused.result.triggered_limit.as_deref(),
        Some("max_concurrent_intake_jobs")
    );

    drop((first, second));
    assert_accepted(&lab.file("a.json", b"{}"));
}
