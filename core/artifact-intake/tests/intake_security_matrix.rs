//! Valid and malformed input matrix for every intake format.
//! Imported content is treated only as data — never executed.

mod support;

use hideeyesaw_artifact_intake::formats::csv::{is_formula_like, neutralize_for_export};
use hideeyesaw_artifact_intake::{
    assert_intake_transition, compression_ratio_exceeded, normalize_relative, IntakeState,
    QuarantineReason as Reason, SourceType, ValidationStatus,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use support::{
    deflated_zeros, evtx_of, seal_evtx, zip_of, Event, Lab, Member, EVENT_TIME, FIRST_RECORD,
    MARKER,
};

/// Take in one malformed file and require a full, correctly classified refusal.
fn refused(name: &str, bytes: impl AsRef<[u8]>, reason: Reason) {
    let lab = Lab::new();
    let bundle = lab.file(name, bytes);
    lab.assert_refused(&bundle, reason, None);
    assert!(bundle.result.quarantine_id.is_some(), "{name} not held");
}

fn accepted(name: &str, bytes: impl AsRef<[u8]>) -> hideeyesaw_artifact_intake::IntakeBundle {
    let lab = Lab::new();
    let bundle = lab.file(name, bytes.as_ref());
    lab.assert_accepted(&bundle, bytes.as_ref());
    bundle
}

fn has_warning(bundle: &hideeyesaw_artifact_intake::IntakeBundle, text: &str) -> bool {
    assert_eq!(
        bundle.manifest.validation_status,
        ValidationStatus::PassedWithWarnings
    );
    assert_eq!(bundle.result.warnings, bundle.manifest.warnings);
    bundle.result.warnings.iter().any(|w| w.contains(text))
}

// -------------------- JSON --------------------

#[test]
fn json_valid_objects_and_arrays() {
    let bundle = accepted(
        "a.json",
        r#"{"cmd":"rm -rf /","url":"http://example.invalid/"}"#,
    );
    assert_eq!(bundle.result.validation_status, ValidationStatus::Passed);
    assert_eq!(bundle.records[0]["cmd"], "rm -rf /");
    let bundle = accepted("a.json", "[1,{\"a\":null}]");
    assert_eq!(bundle.records.len(), 2);
    assert_eq!(bundle.manifest.format_metadata["root_kind"], "array");
}

#[test]
fn json_duplicate_keys_are_recorded_with_path_and_conflict() {
    let bundle = accepted("a.json", r#"{"o":{"k":1,"k":2},"same":3,"same":3}"#);
    assert!(has_warning(&bundle, "2 duplicate JSON keys"));
    assert_eq!(
        bundle.manifest.format_metadata["duplicate_keys"],
        json!([
            {"path": "/o/k", "conflicting_values": true},
            {"path": "/same", "conflicting_values": false},
        ])
    );
}

#[test]
fn json_malformed() {
    refused(
        "a.json",
        format!(r#"{{"a":"{MARKER}""#),
        Reason::MalformedJson,
    );
    refused(
        "a.json",
        format!(r#"{{"a":"\q{MARKER}"}}"#),
        Reason::MalformedJson,
    );
    refused("a.json", format!("{{}} {MARKER}"), Reason::MalformedJson);
    refused("a.json", b"{\"a\":\"\xff\xfe\"}", Reason::InvalidEncoding);
    refused("a.json", b"\xff\xfe{\0}\0", Reason::InvalidEncoding);
    // Unexpected data type at the root.
    refused("a.json", "42", Reason::MalformedInput);
}

// -------------------- XML --------------------

#[test]
fn xml_valid_document() {
    let body =
        r#"<?xml version="1.0" encoding="UTF-8"?><r xmlns:n="urn:x"><n:i a="1">&lt;ok</n:i></r>"#;
    let bundle = accepted("a.xml", body);
    assert_eq!(bundle.manifest.format_metadata["element_count"], 2);
    assert_eq!(bundle.records[1]["element"], "n:i");
}

#[test]
fn xml_instructions_and_urls_stay_data() {
    let bundle = accepted(
        "a.xml",
        r#"<r><?php system("id") ?><a href="http://x.invalid/"/></r>"#,
    );
    assert!(has_warning(&bundle, "not executed: php"));
    assert!(has_warning(&bundle, "not followed"));
}

#[test]
fn xml_malformed() {
    for body in [
        format!("<r><a>{MARKER}</r>"),
        format!("<r>{MARKER}"),
        format!("<n:r>{MARKER}</n:r>"),
        format!("<r n:a='1'>{MARKER}</r>"),
        format!("<r>&broken{MARKER}</r>"),
        format!("<r>&undeclared;{MARKER}</r>"),
        format!("<r/><r>{MARKER}</r>"),
        format!("<r/>{MARKER}"),
    ] {
        refused("a.xml", body, Reason::MalformedXml);
    }
}

#[test]
fn xml_encoding() {
    refused("a.xml", b"<r>\xff\xfe</r>", Reason::InvalidEncoding);
    refused("a.xml", b"\xff\xfe<\0r\0/\0>\0", Reason::InvalidEncoding);
    refused(
        "a.xml",
        r#"<?xml version="1.0" encoding="ISO-8859-1"?><r/>"#,
        Reason::InvalidEncoding,
    );
}

#[test]
fn xml_policy_violations_have_their_own_classes() {
    let xxe = r#"<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"#;
    refused("a.xml", xxe, Reason::ExternalEntityPolicyViolation);
    let laughs = r#"<!DOCTYPE r [<!ENTITY a "aa"><!ENTITY b "&a;&a;">]><r>&b;</r>"#;
    refused("a.xml", laughs, Reason::ExternalEntityPolicyViolation);
    let system = r#"<!DOCTYPE r SYSTEM "http://x.invalid/x.dtd"><r/>"#;
    refused("a.xml", system, Reason::ExternalDtdPolicyViolation);
    let public = r#"<!DOCTYPE r PUBLIC "-//X" "http://x.invalid/x.dtd"><r/>"#;
    refused("a.xml", public, Reason::ExternalDtdPolicyViolation);
    for body in [
        r#"<r xmlns:x="http://www.w3.org/2001/XInclude"><x:include href="/etc/passwd"/></r>"#,
        r#"<r xmlns:s="http://www.w3.org/2001/XMLSchema-instance" s:schemaLocation="u http://x.invalid/"/>"#,
        r#"<?xml-stylesheet href="http://x.invalid/x.xsl"?><r/>"#,
    ] {
        refused("a.xml", body, Reason::UnsafeExternalReference);
    }
}

// -------------------- CSV --------------------

#[test]
fn csv_formulas_and_negative_numbers_are_preserved() {
    let bundle = accepted(
        "a.csv",
        "name,value\nneg,-42\nbad,=1+1\ncmd,-1+cmd|' /C calc'!A0\n",
    );
    assert!(has_warning(&bundle, "2 formula-like fields"));
    let meta = &bundle.manifest.format_metadata;
    assert_eq!(meta["negative_numeric_fields"], 1);
    assert_eq!(meta["columns"], json!(["name", "value"]));
    assert_eq!(bundle.records[1]["fields"], json!(["bad", "=1+1"]));
}

#[test]
fn csv_export_neutralization_spares_negative_numbers() {
    for value in [
        "=CMD()", "+1", "@SUM(A1)", "-SUM(A1)", "\t=1", " =1", "-1+1",
    ] {
        assert!(is_formula_like(value), "{value:?}");
        assert_eq!(neutralize_for_export(value), format!("'{value}"));
    }
    for value in ["-42", "-3.14", "-1,000.50", "-1e5", "-.5", "text", ""] {
        assert!(!is_formula_like(value), "{value:?}");
        assert_eq!(neutralize_for_export(value), value);
    }
}

#[test]
fn csv_delimiters_and_quoting() {
    for (body, delimiter) in [
        ("a;b\n1,5;2\n", ";"),
        ("a\tb\n1\t2\n", "\t"),
        ("a|b\n1|2\n", "|"),
        ("\"x;y;z\",b\n1,2\n", ","),
    ] {
        let bundle = accepted("a.csv", body);
        assert_eq!(bundle.manifest.format_metadata["delimiter"], delimiter);
    }
    let bundle = accepted("a.csv", "a,b\n\"x,\"\"y\"\"\nz\",2\n");
    assert_eq!(bundle.records[0]["fields"], json!(["x,\"y\"\nz", "2"]));

    let mut lab = Lab::new();
    lab.cfg.csv_delimiter = Some(b':');
    let bundle = lab.file("a.csv", "a:b,c\n1:2,3\n");
    assert_eq!(bundle.manifest.format_metadata["column_count"], 2);
}

#[test]
fn csv_inconsistent_rows_are_kept_and_reported() {
    let bundle = accepted("a.csv", "a,b\n1\n1,2,3\n1,2\n");
    assert!(has_warning(&bundle, "row 1: expected 2, got 1"));
    assert!(has_warning(&bundle, "row 2: expected 2, got 3"));
    assert_eq!(bundle.records.len(), 3);
}

#[test]
fn csv_malformed() {
    refused(
        "a.csv",
        format!("a,b\n\"x\"{MARKER},1\n"),
        Reason::MalformedCsv,
    );
    refused(
        "a.csv",
        format!("a,b\n\"{MARKER},1\n"),
        Reason::MalformedCsv,
    );
    refused("a.csv", b"a,b\n\xff\xfe,1\n", Reason::InvalidEncoding);
}

// -------------------- ZIP --------------------

#[test]
fn zip_members_are_inventoried_and_hashed() {
    let nested = zip_of(&[Member::stored("x", "x")]);
    let archive = zip_of(&[
        Member::stored("b/run.sh", "#!/bin/sh\nexit 1\n"),
        Member::stored("empty.txt", ""),
        Member::stored("a\\win.txt", "hello"),
        Member::stored("dir/", ""),
        Member::stored("nested.zip", &nested),
    ]);
    let bundle = accepted("a.zip", archive);
    assert!(has_warning(&bundle, "nested archive was not expanded"));
    let members = &bundle.manifest.child_entries;
    let paths: Vec<_> = members
        .iter()
        .map(|m| m.normalized_member_path.as_str())
        .collect();
    assert_eq!(
        paths,
        ["a/win.txt", "b/run.sh", "dir", "empty.txt", "nested.zip"]
    );
    assert_eq!(members[0].member_path, "a\\win.txt");
    assert_eq!(
        members[0].member_sha256.as_deref(),
        Some(hideeyesaw_artifact_intake::sha256_hex(b"hello").as_str())
    );
    assert_eq!(members[0].compressed_size, Some(5));
    assert_eq!(members[2].entry_type, "directory");
    assert_eq!(members[3].compressed_size, Some(0));
    assert!(members
        .iter()
        .all(|m| m.parent_artifact_id == bundle.result.artifact_id));
}

#[test]
fn zip_unsafe_paths() {
    for name in [
        "../escape",
        "a/../../escape",
        "..\\escape",
        "/etc/passwd",
        "C:\\Windows\\x",
        "\\\\server\\share\\x",
        "//server/share/x",
        "nul\0byte",
    ] {
        refused(
            "a.zip",
            zip_of(&[Member::stored(name, MARKER)]),
            Reason::PathTraversal,
        );
    }
}

#[test]
fn zip_malformed_structure() {
    let good = zip_of(&[Member::stored("a", MARKER)]);
    refused("a.zip", &good[..good.len() / 2], Reason::MalformedZip);
    let mut bad_directory = good.clone();
    let at = good.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    bad_directory[at] = b'X';
    refused("a.zip", bad_directory, Reason::MalformedZip);
    let mut bad_crc = good.clone();
    let at = good.windows(4).position(|w| w == b"SENS").unwrap();
    bad_crc[at] = b'X';
    refused("a.zip", bad_crc, Reason::MalformedZip);
}

#[test]
fn zip_suspicious_members() {
    let with = |change: fn(&mut Member)| {
        let mut member = Member::stored("m", MARKER);
        change(&mut member);
        zip_of(&[member])
    };
    refused("a.zip", with(|m| m.mode = 0o120_777), Reason::UnsafeSymlink);
    refused("a.zip", with(|m| m.mode = 0o020_666), Reason::SpecialFile);
    refused("a.zip", with(|m| m.mode = 0o060_666), Reason::SpecialFile);
    refused("a.zip", with(|m| m.mode = 0o010_666), Reason::SpecialFile);
    refused("a.zip", with(|m| m.flags = 1), Reason::EncryptedArchive);
    refused(
        "a.zip",
        with(|m| m.name = vec![b'x'; 5_000]),
        Reason::SuspiciousStructure,
    );
    // UTF-8 flag set on a name that is not UTF-8.
    let bad_name = with(|m| {
        m.name = b"\xff\xfe".to_vec();
        m.flags = 0x800;
    });
    refused("a.zip", bad_name, Reason::InvalidEncoding);
    let duplicate = zip_of(&[Member::stored("a/b", "1"), Member::stored("a\\b", "2")]);
    refused("a.zip", duplicate, Reason::SuspiciousStructure);
}

#[test]
fn zip_expansion_attacks() {
    let lab = Lab::new();
    let bundle = lab.file("a.zip", deflated_zeros(4 << 20));
    let limit = Some("max_zip_compression_ratio");
    lab.assert_refused(&bundle, Reason::CompressionBomb, limit);

    // Sizes at the 64-bit edge must not wrap around a check.
    let mut huge = Member::stored("m", MARKER);
    huge.size = u64::MAX;
    let bundle = lab.file("a.zip", zip_of(&[huge]));
    lab.assert_refused(&bundle, Reason::CompressionBomb, limit);

    // Data declared, but no compressed bytes: no ratio exists.
    let mut hollow = Member::stored("m", "");
    hollow.size = 10;
    refused("a.zip", zip_of(&[hollow]), Reason::CompressionBomb);
    let mut understated = Member::stored("m", MARKER);
    understated.size = 3;
    refused("a.zip", zip_of(&[understated]), Reason::CompressionBomb);
    let mut overstated = Member::stored("m", MARKER);
    overstated.size += 1;
    refused("a.zip", zip_of(&[overstated]), Reason::SuspiciousStructure);
}

#[test]
fn compression_ratio_arithmetic() {
    assert_eq!(compression_ratio_exceeded(1, 0, 10), None);
    assert_eq!(compression_ratio_exceeded(100, 10, 10), Some(false));
    assert_eq!(compression_ratio_exceeded(101, 10, 10), Some(true));
    assert_eq!(
        compression_ratio_exceeded(u64::MAX, u64::MAX, u32::MAX),
        Some(false)
    );
    assert_eq!(
        compression_ratio_exceeded(u64::MAX, 1, u32::MAX),
        Some(true)
    );
}

#[test]
fn zip_encrypted_member_is_listed_only_when_authorized() {
    let lab = Lab::new();
    let mut secret = Member::stored("s", [0_u8; 20]);
    secret.flags = 1;
    let archive = zip_of(&[secret]);
    let path = lab.write("a.zip", &archive);
    let mut request = lab.request(SourceType::Archive, &path);
    request.authorization.allow_encrypted_archives = true;
    let bundle = lab.run(&request);
    lab.assert_accepted(&bundle, &archive);
    let member = &bundle.manifest.child_entries[0];
    assert_eq!(member.member_sha256, None);
    assert_eq!(member.validation_status, ValidationStatus::Pending);
    assert!(has_warning(&bundle, "not decrypted"));
}

// -------------------- EVTX --------------------

#[test]
fn evtx_fields_are_normalized() {
    let bundle = accepted("a.evtx", evtx_of(&[Event::new(7), Event::new(8)]));
    assert_eq!(bundle.records.len(), 2);
    let record = &bundle.records[0];
    for (field, value) in [
        ("channel", json!("Security")),
        ("provider", json!("HideEyeSaw-Synthetic")),
        ("event_id", json!(4624)),
        ("level", json!(4)),
        ("record_id", json!(7)),
        ("timestamp", json!("2020-01-01T00:00:00Z")),
        ("raw_source_offset", json!(FIRST_RECORD)),
        ("unavailable_fields", json!([])),
    ] {
        assert_eq!(record[field], value, "{field}");
    }
    assert!(!record["not_normalized"].as_array().unwrap().is_empty());
    let complete = &bundle.manifest.format_metadata["complete_field_preservation"];
    assert_eq!(complete, &Value::Bool(false));
}

#[test]
fn evtx_unusual_records_are_kept_and_reported() {
    let mut events = [Event::new(1), Event::new(2)];
    events[0].time = 0;
    events[1].channel = "Other";
    let bundle = accepted("a.evtx", evtx_of(&events));
    assert!(has_warning(&bundle, "record 1 has an invalid timestamp"));
    assert!(has_warning(&bundle, "unexpected channel metadata"));
    assert_eq!(
        bundle.records[0]["unavailable_fields"],
        json!(["timestamp"])
    );

    let mut file = evtx_of(&[Event::new(1)]);
    file[FIRST_RECORD + 28] = 0x7f;
    seal_evtx(&mut file);
    let bundle = accepted("a.evtx", file);
    assert!(has_warning(&bundle, "1 records kept without decoded"));
    assert_eq!(bundle.records[0]["record_number_in_file"], 1);
    assert_eq!(bundle.records[0]["channel"], Value::Null);
    assert!(bundle.records[0]["decode_error"].is_string());
}

#[test]
fn evtx_malformed() {
    let good = evtx_of(&[Event::new(1)]);
    assert_eq!(
        good[FIRST_RECORD + 16..FIRST_RECORD + 24],
        EVENT_TIME.to_le_bytes()
    );
    refused("a.evtx", &good[..100], Reason::MalformedEvtx);
    refused("a.evtx", &good[..5_000], Reason::MalformedEvtx);

    // Damage that a checksum catches.
    let mut flipped = good.clone();
    flipped[FIRST_RECORD + 60] ^= 1;
    refused("a.evtx", flipped, Reason::MalformedEvtx);

    // Damage with checksums made valid again.
    for (offset, bytes) in [
        (38, &[4, 0][..]),
        (FIRST_RECORD, &[0, 0]),
        (FIRST_RECORD + 4, &[0xff, 0xff, 0xff, 0xff]),
        (FIRST_RECORD + 4, &[0, 0, 0, 0]),
        (FIRST_RECORD + 4, &[29, 0, 0, 0]),
        (4_096, b"XXXX"),
        (4_096 + 48, &[0xff, 0xff, 0xff, 0xff]),
    ] {
        let mut bad = good.clone();
        bad[offset..offset + bytes.len()].copy_from_slice(bytes);
        seal_evtx(&mut bad);
        refused("a.evtx", bad, Reason::MalformedEvtx);
    }
}

// -------------------- Type detection --------------------

#[test]
fn unsupported_and_mislabelled_types() {
    refused("a.bin", format!("\0\0{MARKER}"), Reason::UnsupportedType);
    refused("a.csv", b"MZ\0\0", Reason::UnsupportedType);
    refused("a.json", "", Reason::UnsupportedType);
    refused(
        "a.txt",
        format!("just text {MARKER}"),
        Reason::UnsupportedType,
    );

    let lab = Lab::new();
    let path = lab.write("a.csv", format!("{{\"a\":\"{MARKER}\"}}"));
    let mut request = lab.request(SourceType::File, &path);
    request.declared_media_type = Some("text/csv".into());
    lab.assert_refused(&lab.run(&request), Reason::TypeMismatch, None);
    let request = lab.request(SourceType::Archive, &path);
    lab.assert_refused(&lab.run(&request), Reason::TypeMismatch, None);
}

/// The extension must not decide what a file is, or which limits apply to it.
#[test]
fn extension_does_not_bypass_detection() {
    let mut lab = Lab::new();
    lab.cfg.limits.max_json_nesting_depth = 2;
    let bundle = lab.file("a.csv", "[[[1]]]");
    let limit = Some("max_json_nesting_depth");
    lab.assert_refused(&bundle, Reason::RecursionLimitExceeded, limit);
}

// -------------------- Requests --------------------

#[test]
fn incomplete_or_unauthorized_requests_are_rejected() {
    let lab = Lab::new();
    let path = lab.write("a.json", "{}");
    let base = lab.request(SourceType::File, &path);

    let mut request = base.clone();
    request.authorization.case_id = " ".into();
    lab.assert_refused(&lab.run(&request), Reason::UnauthorizedSource, None);
    let mut request = base.clone();
    request.authorization.actor_id = String::new();
    lab.assert_refused(&lab.run(&request), Reason::UnauthorizedSource, None);
    let mut request = base.clone();
    request.authorization.authorized_root = None;
    lab.assert_refused(&lab.run(&request), Reason::UnauthorizedSource, None);
    let mut request = base.clone();
    request.collection_method = String::new();
    lab.assert_refused(&lab.run(&request), Reason::MissingProvenance, None);
    let mut request = base.clone();
    request.authorization.actor_id = "a".repeat(257);
    lab.assert_refused(&lab.run(&request), Reason::MalformedInput, None);
    let mut request = base;
    request.source_type = SourceType::Bytes;
    lab.assert_refused(&lab.run(&request), Reason::MissingProvenance, None);
    request.inline_utf8 = Some(MARKER.into());
    request.declared_filename = "../../a.json".into();
    lab.assert_refused(&lab.run(&request), Reason::PathTraversal, None);
}

#[test]
fn missing_values_are_never_invented() {
    let bundle = accepted("a.json", "{}");
    assert_eq!(bundle.manifest.acquired_at, None);
    let manifest = serde_json::to_value(&bundle.manifest).unwrap();
    assert_eq!(manifest["acquired_at_origin"], "unknown");
    assert!(manifest.get("declared_media_type").is_none());
}

// -------------------- Paths, lifecycle, execution --------------------

#[test]
fn path_normalization() {
    for bad in ["C:/x", "../x", "a\0b", "/x", "\\\\s\\x", "", "."] {
        assert!(normalize_relative(bad).is_err(), "{bad:?}");
    }
    assert_eq!(normalize_relative("a\\.\\b").unwrap(), "a/b");
}

#[test]
fn lifecycle_transitions() {
    use IntakeState::{
        Accepted, Failed, Hashing, ManifestGenerated, Parsing, Preflight, Quarantined, Received,
        Rejected, TypeDetected, Validating,
    };
    let order = [
        Received,
        Preflight,
        Hashing,
        TypeDetected,
        Validating,
        Parsing,
        ManifestGenerated,
        Accepted,
    ];
    for pair in order.windows(2) {
        assert!(assert_intake_transition(pair[0], pair[1]).is_ok());
        assert!(assert_intake_transition(pair[1], pair[0]).is_err());
    }
    for state in &order[..7] {
        assert!(assert_intake_transition(*state, Failed).is_ok());
        if *state != ManifestGenerated {
            assert!(assert_intake_transition(*state, Accepted).is_err());
        }
    }
    assert!(assert_intake_transition(Validating, Quarantined).is_ok());
    assert!(assert_intake_transition(Validating, Rejected).is_ok());
    assert!(assert_intake_transition(ManifestGenerated, Quarantined).is_ok());
    for state in [Accepted, Quarantined, Rejected, Failed] {
        assert!(assert_intake_transition(state, Preflight).is_err());
    }
}

/// The intake crate must contain no way to start a process or open a network connection.
#[test]
fn intake_source_cannot_execute_or_connect() {
    fn scan(dir: &Path, seen: &mut usize) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, seen);
                continue;
            }
            *seen += 1;
            let text = fs::read_to_string(&path).unwrap();
            for banned in [
                "process::Command",
                "Command::new",
                "std::net",
                "libloading",
                "exec(",
            ] {
                assert!(!text.contains(banned), "{} uses {banned}", path.display());
            }
        }
    }
    let mut seen = 0;
    scan(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut seen,
    );
    assert!(seen > 15);
}

/// A script that would leave a file behind if anything ever ran it.
#[test]
fn executable_content_is_never_run() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new();
    let proof = lab.dir.path().join("executed");
    let script = format!("#!/bin/sh\ntouch '{}'\n", proof.display());
    let path = lab.write("run.sh", &script);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    lab.write("a.zip", zip_of(&[Member::stored("run.sh", &script)]));
    let bundle = lab.tree();
    lab.assert_recorded(&bundle);
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert!(!proof.exists());
}
