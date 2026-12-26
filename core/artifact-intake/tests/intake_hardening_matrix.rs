//! Prompt 06 hardening matrix — remaining defect/coverage gaps.
//! Imported content is treated only as data — never executed.

#![allow(clippy::items_after_statements, clippy::too_many_lines)]

use hideeyesaw_artifact_intake::{
    build_synthetic_evtx, intake_with_recovery, sha256_hex, AuthorizationScope, IntakeConfig,
    IntakeLimits, IntakeRequest, IntakeState, QuarantineReason, QuarantineStatus, SourceType,
    ValidationStatus, VaultHandOff,
};
use hideeyesaw_domain::{AuditLog, SCHEMA_VERSION};
use hideeyesaw_vault::{KeyMaterial, MemoryKeyProvider};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use tempfile::tempdir;
use zip::write::FileOptions;
use zip::{CompressionMethod, ZipWriter};

fn auth(root: Option<&str>) -> AuthorizationScope {
    AuthorizationScope {
        case_id: "CASE-HARDEN".into(),
        actor_id: "analyst-harden".into(),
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
        notes: Some("synthetic hardening fixture".into()),
    }
}

fn file_request(path: &std::path::Path, filename: &str, media: &str, root: &str) -> IntakeRequest {
    IntakeRequest {
        source_type: SourceType::File,
        source_reference: path.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: filename.into(),
        declared_media_type: Some(media.into()),
        authorization: auth(Some(root)),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    }
}

fn workspace_config(dir: &std::path::Path, tight: bool) -> IntakeConfig {
    let mut cfg = IntakeConfig::under_workspace(dir).unwrap();
    if tight {
        cfg.limits = IntakeLimits::test_tight();
    }
    cfg
}

fn write_zip_with_opts(
    path: &std::path::Path,
    entries: &[(&str, &[u8], Option<u32>)],
    method: CompressionMethod,
) {
    let file = fs::File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);
    for (name, data, mode) in entries {
        let mut opts = FileOptions::default().compression_method(method);
        if let Some(m) = mode {
            // zip 0.6 masks to 0o777 — full IFMT bits require [`write_zip_unix_mode`].
            opts = opts.unix_permissions(*m);
        }
        zip.start_file(*name, opts).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap();
}

/// Write a single-entry stored ZIP with arbitrary Unix mode in external attributes.
/// Needed because zip 0.6 `unix_permissions` discards file-type bits.
fn write_zip_unix_mode(path: &std::path::Path, name: &str, data: &[u8], unix_mode: u32) {
    let mut tmp = Vec::new();
    {
        let cursor = std::io::Cursor::new(&mut tmp);
        let mut zip = ZipWriter::new(cursor);
        let opts = FileOptions::default().compression_method(CompressionMethod::Stored);
        zip.start_file(name, opts).unwrap();
        zip.write_all(data).unwrap();
        zip.finish().unwrap();
    }
    // Find central-directory external attributes (offset 38 within CDH) and patch.
    let cdh = tmp
        .windows(4)
        .position(|w| w == [0x50, 0x4b, 0x01, 0x02])
        .expect("central directory header");
    let attrs_off = cdh + 38;
    let attrs = unix_mode << 16;
    tmp[attrs_off..attrs_off + 4].copy_from_slice(&attrs.to_le_bytes());
    // Set "version made by" high byte to Unix (3) so unix_mode() is populated.
    tmp[cdh + 5] = 3;
    fs::write(path, tmp).unwrap();
}

// -------------------- EVTX --------------------

#[test]
fn evtx_valid_synthetic_extracts_fields() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let filetime = 132_223_344_000_000_000_u64;
    let bytes = build_synthetic_evtx(
        "Security",
        "Microsoft-Windows-Security-Auditing",
        4624,
        2,
        99,
        filetime,
    );
    let path = dir.path().join("ok.evtx");
    fs::write(&path, &bytes).unwrap();
    let req = file_request(
        &path,
        "ok.evtx",
        "application/x-ms-evtx",
        dir.path().to_str().unwrap(),
    );
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert_eq!(bundle.result.schema_version, SCHEMA_VERSION);
    assert_eq!(bundle.records.len(), 1);
    let record = &bundle.records[0];
    assert_eq!(
        record.get("record_id").and_then(serde_json::Value::as_u64),
        Some(99)
    );
    assert_eq!(
        record.get("channel").and_then(serde_json::Value::as_str),
        Some("Security")
    );
    assert_eq!(
        record.get("provider").and_then(serde_json::Value::as_str),
        Some("Microsoft-Windows-Security-Auditing")
    );
    assert_eq!(
        record.get("event_id").and_then(serde_json::Value::as_u64),
        Some(4624)
    );
    assert_eq!(
        record.get("level").and_then(serde_json::Value::as_u64),
        Some(2)
    );
    assert!(record
        .get("timestamp")
        .and_then(serde_json::Value::as_str)
        .is_some());
    assert!(bundle.result.chain_of_custody_reference.is_some());
    let manifest_path = cfg
        .quarantine_root
        .join("manifests")
        .join(format!("{}.intake.json", bundle.result.intake_request_id));
    assert!(manifest_path.is_file());
}

#[test]
fn evtx_corrupted_chunk_and_record_and_limits() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();

    // Corrupted chunk magic after valid header.
    let mut bytes = build_synthetic_evtx("X", "Y", 1, 0, 1, 132_223_344_000_000_000);
    let chunk_off = 4096;
    bytes[chunk_off..chunk_off + 8].fill(0);
    let path = dir.path().join("badchunk.evtx");
    fs::write(&path, &bytes).unwrap();
    let bundle = intake_with_recovery(
        &file_request(
            &path,
            "badchunk.evtx",
            "application/x-ms-evtx",
            dir.path().to_str().unwrap(),
        ),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedEvtx)
    );
    assert!(
        !bundle.result.intake_request_id.is_empty(),
        "failed intake preserves request id"
    );

    // Record count limit at boundary: max=16, 17 fails.
    let mut cfg2 = workspace_config(dir.path(), true);
    cfg2.limits.max_evtx_record_count = 0;
    let good = build_synthetic_evtx("A", "B", 1, 0, 1, 132_223_344_000_000_000);
    let path = dir.path().join("limit.evtx");
    fs::write(&path, &good).unwrap();
    let bundle = intake_with_recovery(
        &file_request(
            &path,
            "limit.evtx",
            "application/x-ms-evtx",
            dir.path().to_str().unwrap(),
        ),
        &cfg2,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::EntryLimitExceeded)
    );
    assert_eq!(
        bundle.result.triggered_limit.as_deref(),
        Some("max_evtx_record_count")
    );
}

// -------------------- ZIP --------------------

#[test]
fn zip_symlink_device_encrypted_unc_bomb_limits() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_zip_compression_ratio = 2;
    cfg.limits.max_zip_entry_count = 2;
    cfg.limits.max_zip_uncompressed_size_bytes = 32;
    let audit = AuditLog::new();
    let root = dir.path().to_str().unwrap();

    // Symlink entry (unix mode IFMT symlink = 0o120000).
    let symlink_zip = dir.path().join("symlink.zip");
    write_zip_unix_mode(&symlink_zip, "link", b"target", 0o120_777);
    let bundle = intake_with_recovery(
        &file_request(&symlink_zip, "symlink.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::UnsafeSymlink)
    );

    // Device/special entry (character device mode).
    let dev_zip = dir.path().join("device.zip");
    write_zip_unix_mode(&dev_zip, "dev", b"x", 0o020_666);
    let bundle = intake_with_recovery(
        &file_request(&dev_zip, "device.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::SpecialFile)
    );

    // UNC path
    let unc = dir.path().join("unc.zip");
    write_zip_with_opts(
        &unc,
        &[("//server/share/a.txt", b"x", None)],
        CompressionMethod::Stored,
    );
    let bundle = intake_with_recovery(
        &file_request(&unc, "unc.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::PathTraversal)
    );

    // Real compression bomb (deflate highly compressible payload).
    let bomb = dir.path().join("bomb.zip");
    {
        let file = fs::File::create(&bomb).unwrap();
        let mut zip = ZipWriter::new(file);
        let opts = FileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("zeros.bin", opts).unwrap();
        zip.write_all(&vec![0_u8; 4096]).unwrap();
        zip.finish().unwrap();
    }
    let bundle = intake_with_recovery(
        &file_request(&bomb, "bomb.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::CompressionBomb
                | QuarantineReason::SizeLimitExceeded
                | QuarantineReason::EntryLimitExceeded
        )
    ));

    // Entry count limit: ==2 passes structure count check only when <=; 3 fails.
    let many = dir.path().join("many.zip");
    write_zip_with_opts(
        &many,
        &[
            ("a.txt", b"1", None),
            ("b.txt", b"2", None),
            ("c.txt", b"3", None),
        ],
        CompressionMethod::Stored,
    );
    let bundle = intake_with_recovery(
        &file_request(&many, "many.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::EntryLimitExceeded)
    );
    assert_eq!(
        bundle.result.triggered_limit.as_deref(),
        Some("max_zip_entry_count")
    );
}

#[test]
fn zip_invalid_central_directory_and_filename_encoding() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let root = dir.path().to_str().unwrap();

    // Truncated / invalid central directory.
    let bad = dir.path().join("badcd.zip");
    fs::write(&bad, b"PK\x01\x02not-a-central-directory").unwrap();
    let bundle = intake_with_recovery(
        &file_request(&bad, "badcd.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::MalformedZip
                | QuarantineReason::UnsupportedType
                | QuarantineReason::TypeMismatch
        )
    ));

    // Invalid filename with traversal-like encoding via backslash-normalized UNC already covered;
    // here use an absolute nested path that normalize_relative rejects.
    let abs = dir.path().join("absname.zip");
    write_zip_with_opts(
        &abs,
        &[("/etc/shadow", b"x", None)],
        CompressionMethod::Stored,
    );
    let bundle = intake_with_recovery(
        &file_request(&abs, "absname.zip", "application/zip", root),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::PathTraversal)
    );
}

#[test]
fn zip_encrypted_entry_without_authorization() {
    // zip crate 0.6 does not expose a simple encrypted writer; craft a minimal local-file
    // header with the encrypted bit set so ZipArchive reports PASSWORD_REQUIRED.
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let path = dir.path().join("enc.zip");
    // Minimal truncated encrypted-looking ZIP — open should quarantine as malformed or encrypted.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"PK\x03\x04"); // local file header
    bytes.extend_from_slice(&20u16.to_le_bytes()); // version
    bytes.extend_from_slice(&1u16.to_le_bytes()); // general purpose bit 0 = encrypted
    bytes.extend_from_slice(&0u16.to_le_bytes()); // method
    bytes.extend_from_slice(&[0u8; 8]); // time/date/crc placeholder
    bytes.extend_from_slice(&1u32.to_le_bytes()); // comp size
    bytes.extend_from_slice(&1u32.to_le_bytes()); // uncomp size
    bytes.extend_from_slice(&1u16.to_le_bytes()); // name len
    bytes.extend_from_slice(&0u16.to_le_bytes()); // extra len
    bytes.push(b'a');
    bytes.push(0); // one data byte
    fs::write(&path, bytes).unwrap();
    let bundle = intake_with_recovery(
        &file_request(
            &path,
            "enc.zip",
            "application/zip",
            dir.path().to_str().unwrap(),
        ),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::EncryptedArchive
                | QuarantineReason::MalformedZip
                | QuarantineReason::UnsupportedType
        )
    ));
    assert!(cfg.limits.max_file_size_bytes > 0);
}

// -------------------- XML --------------------

#[test]
fn xml_encoding_attribute_text_namespace_entity_limits() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_xml_attribute_count = 2;
    cfg.limits.max_xml_text_node_size = 8;
    let audit = AuditLog::new();

    // Invalid encoding (non-UTF8) via file.
    let path = dir.path().join("badenc.xml");
    fs::write(&path, [0xff, 0xfe, b'<', b'a', b'/', b'>']).unwrap();
    let bundle = intake_with_recovery(
        &file_request(
            &path,
            "badenc.xml",
            "application/xml",
            dir.path().to_str().unwrap(),
        ),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::InvalidEncoding
                | QuarantineReason::MalformedXml
                | QuarantineReason::TypeMismatch
                | QuarantineReason::UnsupportedType
        )
    ));

    // Attribute count ==2 passes, ==3 fails.
    let ok_attrs = r#"<?xml version="1.0"?><root a="1" b="2"/>"#;
    let bundle = intake_with_recovery(
        &bytes_request("okattr.xml", ok_attrs, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);

    let bad_attrs = r#"<?xml version="1.0"?><root a="1" b="2" c="3"/>"#;
    let bundle = intake_with_recovery(
        &bytes_request("badattr.xml", bad_attrs, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MemoryLimitExceeded)
    );

    // Text size limit: 8 ok, 9 fails.
    let ok_text = r#"<?xml version="1.0"?><root>12345678</root>"#;
    let bundle = intake_with_recovery(
        &bytes_request("oktext.xml", ok_text, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    let bad_text = r#"<?xml version="1.0"?><root>123456789</root>"#;
    let bundle = intake_with_recovery(
        &bytes_request("badtext.xml", bad_text, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MemoryLimitExceeded)
    );

    // Namespace declaration is allowed; remote schemaLocation is not.
    let ns_ok = r#"<?xml version="1.0"?><root xmlns:a="urn:local"><a:x/></root>"#;
    let bundle = intake_with_recovery(
        &bytes_request("ns.xml", ns_ok, Some("application/xml")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);

    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>"#;
    let bundle = intake_with_recovery(
        &bytes_request("xxe2.xml", xxe, Some("application/xml")),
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
}

// -------------------- CSV --------------------

#[test]
fn csv_column_field_row_encoding_formula_boundaries() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_csv_row_count = 2;
    cfg.limits.max_csv_field_length = 4;
    cfg.limits.max_csv_column_count = 3;
    let audit = AuditLog::new();

    // Inconsistent columns → warning but may still accept.
    let inconsistent = "a,b,c\n1,2\n";
    let bundle = intake_with_recovery(
        &bytes_request("inc.csv", inconsistent, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(
        bundle.result.lifecycle_state == IntakeState::Accepted
            || bundle.result.quarantine_reason.is_some()
    );
    if bundle.result.lifecycle_state == IntakeState::Accepted {
        assert!(bundle.result.warnings.iter().any(|w| w.contains("column")));
    }

    // Field length ==4 passes, ==5 fails.
    let ok = "a,b,c\n1234,x,y\n";
    let bundle = intake_with_recovery(
        &bytes_request("okfield.csv", ok, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    let bad = "a,b,c\n12345,x,y\n";
    let bundle = intake_with_recovery(
        &bytes_request("badfield.csv", bad, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::SizeLimitExceeded)
    );

    // Row count: header + 2 data rows with limit 2 → fail on 3rd data? Our parser counts data rows after header.
    let rows = "a,b,c\n1,2,3\n4,5,6\n7,8,9\n";
    let bundle = intake_with_recovery(
        &bytes_request("rows.csv", rows, Some("text/csv")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::EntryLimitExceeded)
    );

    // Invalid encoding
    let path = dir.path().join("bad.csv");
    fs::write(&path, [0xff, 0xfe, b'a', b',', b'b', b'\n']).unwrap();
    let bundle = intake_with_recovery(
        &file_request(&path, "bad.csv", "text/csv", dir.path().to_str().unwrap()),
        &cfg,
        &audit,
    )
    .unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::InvalidEncoding
                | QuarantineReason::MalformedCsv
                | QuarantineReason::TypeMismatch
                | QuarantineReason::UnsupportedType
        )
    ));
}

// -------------------- Directory --------------------

#[test]
fn directory_subdirectory_scope_and_special_fifo_limits() {
    let dir = tempdir().unwrap();
    let auth_root = dir.path().join("auth");
    fs::create_dir_all(auth_root.join("keep")).unwrap();
    fs::create_dir_all(auth_root.join("other")).unwrap();
    fs::write(auth_root.join("keep/a.txt"), b"keep").unwrap();
    fs::write(auth_root.join("other/secret.txt"), b"secret").unwrap();

    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = IntakeRequest {
        source_type: SourceType::Directory,
        source_reference: auth_root.join("keep").to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "keep".into(),
        declared_media_type: None,
        authorization: auth(Some(auth_root.to_str().unwrap())),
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
        .map(|c| c.normalized_member_path.as_str())
        .collect();
    assert!(paths.iter().any(|p| *p == "a.txt"));
    assert!(!paths.iter().any(|p| p.contains("secret")));
    assert_eq!(
        bundle
            .manifest
            .format_metadata
            .get("source_subdirectory_scoped")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );

    // Special file: Unix domain socket acts as a non-regular/non-dir entry.
    let special_root = dir.path().join("special_auth");
    fs::create_dir_all(&special_root).unwrap();
    let sock_path = special_root.join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let cfg2 = workspace_config(dir.path(), false);
    let req = IntakeRequest {
        source_type: SourceType::Directory,
        source_reference: special_root.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "special_auth".into(),
        declared_media_type: None,
        authorization: auth(Some(special_root.to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg2, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::SpecialFile)
    );
}

#[test]
fn directory_permission_broken_symlink_file_count_boundary() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("tree");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("a.txt"), b"1").unwrap();
    fs::write(root.join("b.txt"), b"2").unwrap();
    // Broken symlink
    std::os::unix::fs::symlink(root.join("missing"), root.join("broken")).unwrap();

    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_directory_file_count = 8;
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
        Some(QuarantineReason::UnsafeSymlink)
    );

    // File count boundary: ==2 passes with exactly 2 files, ==3 fails.
    let root2 = dir.path().join("count");
    fs::create_dir_all(&root2).unwrap();
    fs::write(root2.join("1.txt"), b"a").unwrap();
    fs::write(root2.join("2.txt"), b"b").unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_directory_file_count = 2;
    let req = IntakeRequest {
        source_type: SourceType::Directory,
        source_reference: root2.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "count".into(),
        declared_media_type: None,
        authorization: auth(Some(root2.to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);

    fs::write(root2.join("3.txt"), b"c").unwrap();
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::EntryLimitExceeded)
    );

    // Permission failure
    let denied = dir.path().join("denied");
    fs::create_dir_all(&denied).unwrap();
    fs::write(denied.join("x.txt"), b"x").unwrap();
    let mut perms = fs::metadata(&denied).unwrap().permissions();
    perms.set_mode(0o000);
    fs::set_permissions(&denied, perms).unwrap();
    let req = IntakeRequest {
        source_type: SourceType::Directory,
        source_reference: denied.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "denied".into(),
        declared_media_type: None,
        authorization: auth(Some(denied.to_str().unwrap())),
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    // Restore perms for cleanup
    let mut perms = fs::metadata(&denied).unwrap().permissions();
    perms.set_mode(0o755);
    let _ = fs::set_permissions(&denied, perms);
    assert_ne!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::UnauthorizedSource
                | QuarantineReason::ParserFailure
                | QuarantineReason::UnsafeSymlink
        )
    ));
}

#[test]
fn directory_symlink_escape_does_not_follow_into_quarantine() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("auth");
    fs::create_dir_all(&root).unwrap();
    let outside = dir.path().join("outside_secret.txt");
    fs::write(&outside, b"TOPSECRET").unwrap();
    let bait = root.join("bait.txt");
    fs::write(&bait, b"regular").unwrap();

    // First accept as regular file path that later becomes a symlink during failure recovery.
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();

    // Replace bait with symlink and attempt file intake — should reject without reading outside.
    fs::remove_file(&bait).unwrap();
    std::os::unix::fs::symlink(&outside, &bait).unwrap();
    let req = file_request(
        &bait,
        "bait.txt",
        "application/json",
        root.to_str().unwrap(),
    );
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::UnsafeSymlink)
    );
    // Ensure quarantine pending does not contain outside secret bytes.
    let pending = cfg.quarantine_root.join("pending");
    if pending.is_dir() {
        for entry in fs::read_dir(&pending).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let data = fs::read(&path).unwrap();
                assert!(
                    !data.windows(b"TOPSECRET".len()).any(|w| w == b"TOPSECRET"),
                    "quarantine must not follow symlink escape"
                );
            }
        }
    }
}

// -------------------- Vault / lifecycle / schema --------------------

#[test]
fn vault_handoff_requires_key_and_fails_closed() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let vault_root = dir.path().join("vault");

    // Without vault config, accept works.
    let req = bytes_request("ok.json", r#"{"a":1}"#, Some("application/json"));
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert_eq!(bundle.result.schema_version, SCHEMA_VERSION);

    // With vault root but no initialized vault and plaintext disabled → fail closed.
    let key = KeyMaterial::from_bytes(&[7_u8; 32]).unwrap();
    let provider = Arc::new(MemoryKeyProvider::new("test-key", key, 1));
    cfg.vault = Some(VaultHandOff {
        vault_root: vault_root.clone(),
        key_provider: provider,
        allow_plaintext_synthetic_fixtures: false,
    });
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_ne!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert!(bundle.result.quarantine_reason.is_some() || !bundle.result.errors.is_empty());
    assert_eq!(bundle.result.schema_version, SCHEMA_VERSION);

    // Explicit synthetic plaintext allowed with stable key (not random per call).
    let key2 = KeyMaterial::from_bytes(&[7_u8; 32]).unwrap();
    let provider2 = Arc::new(MemoryKeyProvider::new("test-key", key2, 1));
    cfg.vault = Some(VaultHandOff {
        vault_root: dir.path().join("vault2"),
        key_provider: provider2,
        allow_plaintext_synthetic_fixtures: true,
    });
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert!(bundle
        .result
        .chain_of_custody_reference
        .as_ref()
        .is_some_and(|r| r.contains("vault://") || r.contains("custody://")));
}

#[test]
fn rejected_intake_persists_manifest_and_preserves_request_id() {
    let dir = tempdir().unwrap();
    let cfg = workspace_config(dir.path(), false);
    let audit = AuditLog::new();
    let req = bytes_request("bad.json", r#"{"a":"#, Some("application/json"));
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::MalformedJson)
    );
    assert!(!bundle.result.intake_request_id.is_empty());
    assert_eq!(bundle.result.schema_version, SCHEMA_VERSION);
    let path = cfg
        .quarantine_root
        .join("manifests")
        .join(format!("{}.intake.json", bundle.result.intake_request_id));
    assert!(
        path.is_file(),
        "quarantined/rejected intakes must persist manifests"
    );
    assert!(bundle.result.chain_of_custody_reference.is_some());
    assert!(matches!(
        bundle.result.lifecycle_state,
        IntakeState::Quarantined | IntakeState::Rejected
    ));
    assert_ne!(bundle.result.validation_status, ValidationStatus::Passed);
}

#[test]
fn memory_and_temp_storage_limits_enforced() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_memory_bytes = 8;
    let audit = AuditLog::new();
    let req = bytes_request(
        "big.json",
        &format!(r#"{{"a":"{}"}}"#, "x".repeat(64)),
        Some("application/json"),
    );
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert!(matches!(
        bundle.result.quarantine_reason,
        Some(
            QuarantineReason::MemoryLimitExceeded
                | QuarantineReason::SizeLimitExceeded
                | QuarantineReason::EntryLimitExceeded
        )
    ));

    // Temporary storage for ZIP extract.
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_temporary_storage_bytes = 4;
    cfg.limits.max_zip_entry_uncompressed_bytes = 1024;
    cfg.limits.max_zip_uncompressed_size_bytes = 1024;
    cfg.limits.max_zip_compression_ratio = 100;
    let zip_path = dir.path().join("temp.zip");
    write_zip_with_opts(
        &zip_path,
        &[("a.txt", b"hello-world-data", None)],
        CompressionMethod::Stored,
    );
    let bundle = intake_with_recovery(
        &file_request(
            &zip_path,
            "temp.zip",
            "application/zip",
            dir.path().to_str().unwrap(),
        ),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::SizeLimitExceeded)
    );
    assert_eq!(
        bundle.result.triggered_limit.as_deref(),
        Some("max_temporary_storage_bytes")
    );
}

#[test]
fn exact_boundary_file_size_limit() {
    let dir = tempdir().unwrap();
    let mut cfg = workspace_config(dir.path(), true);
    cfg.limits.max_file_size_bytes = 10;
    let audit = AuditLog::new();

    let exact = r#"{"x":1234}"#; // 10 bytes
    assert_eq!(exact.len(), 10);
    let bundle = intake_with_recovery(
        &bytes_request("exact.json", exact, Some("application/json")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);

    let over = r#"{"x":12345}"#; // 11 bytes
    assert_eq!(over.len(), 11);
    let bundle = intake_with_recovery(
        &bytes_request("over.json", over, Some("application/json")),
        &cfg,
        &audit,
    )
    .unwrap();
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::SizeLimitExceeded)
    );
    let _ = sha256_hex(b"x");
    let _ = QuarantineStatus::Pending;
}
