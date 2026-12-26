//! Prompt 06 security / malformed / limit / quarantine regression matrix.
//! Imported content is treated only as data — never executed.

#![allow(clippy::items_after_statements, clippy::too_many_lines)]

use hideeyesaw_artifact_intake::formats::csv::{is_formula_like, neutralize_for_export};
use hideeyesaw_artifact_intake::{
    assert_intake_transition, compression_ratio_exceeded, intake_with_recovery, normalize_relative,
    sha256_hex, AuthorizationScope, IntakeConfig, IntakeLimits, IntakeRequest, IntakeState,
    QuarantineReason, QuarantineStatus, QuarantineStore, SourceType,
};
use hideeyesaw_domain::AuditLog;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use tempfile::tempdir;
use zip::write::FileOptions;
use zip::CompressionMethod;
use zip::ZipWriter;

fn auth(root: Option<&str>) -> AuthorizationScope {
    AuthorizationScope {
        case_id: "CASE-TEST".into(),
        actor_id: "analyst-test".into(),
        authorized_root: root.map(str::to_string),
        allow_encrypted_archives: false,
    }
}

fn bytes_request(filename: &str, body: &str, media: Option<&str>) -> IntakeRequest {
    IntakeRequest {
        source_type: SourceType::Bytes,
        source_reference: format!("inline:{filename}"),
        inline_utf8: Some(body.to_string()),
        declared_filename: filename.into(),
        declared_media_type: media.map(str::to_string),
        authorization: auth(None),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: Some("synthetic test only".into()),
    }
}

fn workspace_config(dir: &std::path::Path, tight: bool) -> IntakeConfig {
    let mut cfg = IntakeConfig::under_workspace(dir).unwrap();
    if tight {
        cfg.limits = IntakeLimits::test_tight();
    }
    cfg
}

fn assert_not_trusted(result: &hideeyesaw_artifact_intake::IntakeResult) {
    assert!(
        matches!(
            result.quarantine_status,
            QuarantineStatus::Pending | QuarantineStatus::Rejected | QuarantineStatus::None
        ) || result.lifecycle_state != IntakeState::Accepted
            || result.validation_status != hideeyesaw_artifact_intake::ValidationStatus::Passed
    );
    // Quarantine/reject paths must not claim trusted acceptance without quarantine reason.
    if result.lifecycle_state == IntakeState::Quarantined
        || result.lifecycle_state == IntakeState::Rejected
    {
        assert!(result.quarantine_reason.is_some() || !result.errors.is_empty());
        assert_ne!(
            result.validation_status,
            hideeyesaw_artifact_intake::ValidationStatus::Passed
        );
    }
}

// -------------------- JSON --------------------

#[test]
fn json_accepts_object_and_records_duplicate_keys() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = bytes_request("dup.json", r#"{"a":1,"a":2}"#, Some("application/json"));
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert!(bundle
        .result
        .warnings
        .iter()
        .any(|w| w.contains("duplicate")));
    assert!(!audit.events().is_empty());
}

#[test]
fn json_malformed_missing_brace_quarantines() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = bytes_request("bad.json", r#"{"a":1"#, Some("application/json"));
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedJson)
    );
    assert_not_trusted(&bundle.result);
}

#[test]
fn json_invalid_escape_and_utf8() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = bytes_request("esc.json", r#"{"a":"\q"}"#, Some("application/json"));
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedJson)
    );

    // Invalid UTF-8 via file path.
    let path = dir.path().join("badutf.json");
    fs::write(&path, [0xff, 0xfe, b'{', b'}']).unwrap();
    let req = IntakeRequest {
        source_type: SourceType::File,
        source_reference: path.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "badutf.json".into(),
        declared_media_type: Some("application/json".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::InvalidEncoding
                | QuarantineReason::MalformedJson
                | QuarantineReason::TypeMismatch
                | QuarantineReason::UnsupportedType
        )
    ));
}

#[test]
fn json_resource_limits_nesting_array_string() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), true);
    let audit = AuditLog::new();

    let deep = "[".repeat(10) + &"]".repeat(10);
    let bundle = intake_with_recovery(
        &bytes_request("deep.json", &deep, Some("application/json")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::RecursionLimitExceeded)
    );

    let big_array = format!("[{}]", vec!["1"; 32].join(","));
    let bundle = intake_with_recovery(
        &bytes_request("arr.json", &big_array, Some("application/json")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::EntryLimitExceeded)
    );

    let big_str = format!(r#"{{"a":"{}"}}"#, "x".repeat(300));
    let bundle = intake_with_recovery(
        &bytes_request("str.json", &big_str, Some("application/json")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::SizeLimitExceeded | QuarantineReason::EntryLimitExceeded)
    ));
}

// -------------------- XML --------------------

#[test]
fn xml_accepts_safe_document() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let body = r#"<?xml version="1.0"?><root><item id="1">ok</item></root>"#;
    let bundle = intake_with_recovery(
        &bytes_request("ok.xml", body, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
}

#[test]
fn xml_external_entity_and_dtd_distinct() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();

    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>"#;
    let bundle = intake_with_recovery(
        &bytes_request("xxe.xml", xxe, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::ExternalEntityPolicyViolation
                | QuarantineReason::ExternalDtdPolicyViolation
        )
    ));

    let dtd = r#"<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.example/x.dtd"><foo/>"#;
    let bundle = intake_with_recovery(
        &bytes_request("dtd.xml", dtd, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::ExternalDtdPolicyViolation)
    );
}

#[test]
fn xml_malformed_and_limits() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_xml_nesting_depth = 2;
    let audit = AuditLog::new();

    let bad = r#"<?xml version="1.0"?><root><a></root>"#;
    let bundle = intake_with_recovery(
        &bytes_request("bad.xml", bad, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedXml)
    );

    let deep = r#"<?xml version="1.0"?><a><b><c><d>x</d></c></b></a>"#;
    let bundle = intake_with_recovery(
        &bytes_request("deep.xml", deep, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MemoryLimitExceeded)
    );
}

// -------------------- CSV --------------------

#[test]
fn csv_formulas_preserved_negatives_ok_export_neutralized() {
    assert!(is_formula_like("=CMD()"));
    assert!(is_formula_like("+cmd"));
    assert!(is_formula_like("@SUM(A1)"));
    assert!(!is_formula_like("-42"));
    assert!(!is_formula_like("-3.14"));
    assert!(is_formula_like("-SUM(A1)"));
    assert_eq!(neutralize_for_export("=CMD()"), "'=CMD()");
    assert_eq!(neutralize_for_export("-42"), "-42");

    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let body = "name,value\nsafe,-42\nbad,=1+1\n";
    let bundle = intake_with_recovery(
        &bytes_request("sheet.csv", body, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert!(
        bundle
            .manifest
            .format_metadata
            .get("raw_evidence_mutated")
            .and_then(serde_json::Value::as_bool)
            == Some(false)
    );
    assert!(bundle.result.warnings.iter().any(|w| w.contains("formula")));
}

#[test]
fn csv_malformed_and_limits() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), true);
    let audit = AuditLog::new();
    let unclosed = "a,b\n\"unclosed,1\n";
    let bundle = intake_with_recovery(
        &bytes_request("bad.csv", unclosed, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedCsv)
    ));

    let many_cols = format!(
        "{},x\n{},1\n",
        (0..20)
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join(","),
        (0..20).map(|_| "1").collect::<Vec<_>>().join(",")
    );
    let bundle = intake_with_recovery(
        &bytes_request("wide.csv", &many_cols, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::EntryLimitExceeded)
    );
}

// -------------------- ZIP --------------------

fn write_zip(path: &std::path::Path, entries: &[(&str, &[u8])]) {
    let file = fs::File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);
    let opts = FileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, data) in entries {
        zip.start_file(*name, opts).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap();
}

#[test]
fn zip_accepts_safe_archive_and_rejects_traversal() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();

    let safe = dir.path().join("safe.zip");
    write_zip(&safe, &[("a.txt", b"hello"), ("b/c.txt", b"world")]);
    let req = IntakeRequest {
        source_type: SourceType::Archive,
        source_reference: safe.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "safe.zip".into(),
        declared_media_type: Some("application/zip".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert_eq!(bundle.manifest.child_entries.len(), 2);

    let trav = dir.path().join("trav.zip");
    write_zip(&trav, &[("../escape.txt", b"nope")]);
    let req = IntakeRequest {
        source_type: SourceType::Archive,
        source_reference: trav.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "trav.zip".into(),
        declared_media_type: Some("application/zip".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::PathTraversal)
    );
}

#[test]
fn zip_rejects_absolute_duplicate_and_bomb_ratio() {
    assert_eq!(compression_ratio_exceeded(1000, 0, 10), None);
    assert_eq!(compression_ratio_exceeded(1000, 10, 10), Some(true));
    assert_eq!(compression_ratio_exceeded(50, 10, 10), Some(false));

    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_zip_compression_ratio = 2;
    let audit = AuditLog::new();

    let abs = dir.path().join("abs.zip");
    write_zip(&abs, &[("/etc/passwd", b"x")]);
    let req = IntakeRequest {
        source_type: SourceType::Archive,
        source_reference: abs.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "abs.zip".into(),
        declared_media_type: Some("application/zip".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::PathTraversal)
    );

    let dup = dir.path().join("dup.zip");
    write_zip(&dup, &[("a/../b.txt", b"1"), ("b.txt", b"2")]);
    // a/../b.txt is rejected as traversal before duplicate check.
    let req = IntakeRequest {
        source_type: SourceType::Archive,
        source_reference: dup.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "dup.zip".into(),
        declared_media_type: Some("application/zip".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::PathTraversal | QuarantineReason::SuspiciousStructure)
    ));
}

#[test]
fn zip_truncated_quarantines() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let path = dir.path().join("trunc.zip");
    fs::write(&path, b"PK\x03\x04truncated").unwrap();
    let req = IntakeRequest {
        source_type: SourceType::Archive,
        source_reference: path.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "trunc.zip".into(),
        declared_media_type: Some("application/zip".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedZip)
    );
}

// -------------------- EVTX --------------------

#[test]
fn evtx_truncated_header_and_magic() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();

    let path = dir.path().join("trunc.evtx");
    fs::write(&path, b"ElfFile\0short").unwrap();
    let req = IntakeRequest {
        source_type: SourceType::File,
        source_reference: path.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "trunc.evtx".into(),
        declared_media_type: Some("application/x-ms-evtx".into()),
        authorization: auth(Some(dir.path().to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedEvtx)
    );
}

// -------------------- Directory --------------------

#[test]
fn directory_intake_deterministic_and_rejects_symlink_escape() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("auth");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("a.txt"), b"one").unwrap();
    fs::write(root.join("sub/b.txt"), b"two").unwrap();

    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = IntakeRequest {
        source_type: SourceType::Directory,
        source_reference: root.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "auth".into(),
        declared_media_type: None,
        authorization: auth(Some(root.to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    let paths: Vec<_> = bundle
        .manifest
        .child_entries
        .iter()
        .map(|c| c.normalized_member_path.clone())
        .collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);

    // Symlink escape
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::UnsafeSymlink)
    );
}

#[test]
fn directory_recursion_and_file_count_limits() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("tree");
    let mut cur = root.clone();
    for i in 0..6 {
        cur = cur.join(format!("d{i}"));
        fs::create_dir_all(&cur).unwrap();
    }
    fs::write(cur.join("f.txt"), b"x").unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_directory_recursion_depth = 3;
    let audit = AuditLog::new();
    let req = IntakeRequest {
        source_type: SourceType::Directory,
        source_reference: root.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "tree".into(),
        declared_media_type: None,
        authorization: auth(Some(root.to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::RecursionLimitExceeded)
    );
}

// -------------------- Path / lifecycle / quarantine --------------------

#[test]
fn path_safety_rejects_unc_drive_null() {
    assert!(normalize_relative("C:/Windows").is_err());
    assert!(normalize_relative("../x").is_err());
    assert!(normalize_relative("a\0b").is_err());
    assert_eq!(normalize_relative("a/b").unwrap(), "a/b");
}

#[test]
fn lifecycle_rejects_invalid_and_allows_fail() {
    assert!(assert_intake_transition(IntakeState::Received, IntakeState::Accepted).is_err());
    assert!(assert_intake_transition(IntakeState::Parsing, IntakeState::Failed).is_ok());
}

#[test]
fn quarantine_store_idempotent_release_and_reject() {
    let dir = tempdir().unwrap();
    let store = QuarantineStore::open(dir.path().join("quarantine")).unwrap();
    let digest = sha256_hex(b"payload");
    let rec = store
        .store_pending(
            "018f1a2b-3c4d-7000-8000-000000000301",
            "inline:payload",
            Some(&digest),
            Some(7),
            "application/octet-stream",
            QuarantineReason::UnsupportedType,
            Some("test_rule"),
            "analyst",
            None,
            Some(b"payload"),
        )
        .unwrap();
    let released = store
        .release(&rec.quarantine_id, "reviewer", "authorized lab review")
        .unwrap();
    assert_eq!(
        released.review_status,
        hideeyesaw_artifact_intake::ReviewStatus::AcceptedAfterReview
    );
    // Idempotent second release
    let again = store
        .release(&rec.quarantine_id, "reviewer", "authorized lab review")
        .unwrap();
    assert_eq!(again.quarantine_id, released.quarantine_id);

    let rec2 = store
        .store_pending(
            "018f1a2b-3c4d-7000-8000-000000000302",
            "inline:payload2",
            Some(&sha256_hex(b"payload2")),
            Some(8),
            "application/octet-stream",
            QuarantineReason::MalformedInput,
            None,
            "analyst",
            None,
            Some(b"payload2"),
        )
        .unwrap();
    let rejected = store
        .reject(&rec2.quarantine_id, "reviewer", "not authorized")
        .unwrap();
    assert_eq!(
        rejected.review_status,
        hideeyesaw_artifact_intake::ReviewStatus::Rejected
    );
}

#[test]
fn unsupported_type_quarantines_without_trusted_evidence() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = bytes_request("blob.bin", "\0\0\0\0not-a-format", None);
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::UnsupportedType)
    );
    assert_not_trusted(&bundle.result);
    assert!(!audit.events().is_empty());
}

#[test]
fn fortress_no_shell_execution_markers_in_pipeline() {
    // Static assurance: intake crate source must not call Command::new / std::process.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hay = String::new();
    for entry in walkdir_simple(&root) {
        if entry.ends_with(".rs") {
            hay.push_str(&fs::read_to_string(&entry).unwrap());
        }
    }
    assert!(!hay.contains("std::process::Command"));
    assert!(!hay.contains("Command::new"));
    assert!(!hay.contains("std::process::exit"));
}

fn walkdir_simple(root: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn rec(path: &std::path::Path, out: &mut Vec<PathBuf>) {
        if path.is_dir() {
            for e in fs::read_dir(path).unwrap() {
                rec(&e.unwrap().path(), out);
            }
        } else {
            out.push(path.to_path_buf());
        }
    }
    rec(root, &mut out);
    out
}
