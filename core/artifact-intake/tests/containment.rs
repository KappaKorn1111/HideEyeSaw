//! Source containment, directory intake, vault hand-off, and quarantine review.

mod support;

use hideeyesaw_artifact_intake::custody::read_chain;
use hideeyesaw_artifact_intake::{
    IntakeError, IntakeState, ManifestChildEntry, QuarantineReason as Reason, QuarantineRecord,
    QuarantineStatus, QuarantineStore, ReviewAuthorization, ReviewStatus, SourceType,
    ValidationStatus,
};
use hideeyesaw_domain::{AuditLog, EntityId};
use hideeyesaw_policy::SubjectType;
use hideeyesaw_vault::{ChainEventType, EncryptionConfig, KeyMaterial, MemoryKeyProvider, Vault};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use support::{enroll, staff, Lab, AT, MARKER};

fn child<'a>(children: &'a [ManifestChildEntry], path: &str) -> &'a ManifestChildEntry {
    children
        .iter()
        .find(|c| c.normalized_member_path == path)
        .unwrap_or_else(|| panic!("no child {path}"))
}

// -------------------- Single files --------------------

#[test]
fn symlinked_source_is_rejected_without_reading_its_target() {
    let lab = Lab::new();
    let outside = lab.dir.path().join("outside.json");
    fs::write(&outside, format!("{{\"a\":\"{MARKER}\"}}")).unwrap();
    symlink(&outside, lab.root.join("link.json")).unwrap();
    fs::create_dir(lab.dir.path().join("other")).unwrap();
    fs::write(lab.dir.path().join("other/a.json"), "{}").unwrap();
    symlink(lab.dir.path().join("other"), lab.root.join("dir")).unwrap();
    for name in ["link.json", "dir/a.json"] {
        let bundle = lab.run(&lab.request(SourceType::File, &lab.root.join(name)));
        lab.assert_refused(&bundle, Reason::UnsafeSymlink, None);
        assert_eq!(bundle.result.quarantine_id, None);
    }
}

#[test]
fn paths_outside_the_authorized_root_are_rejected() {
    let lab = Lab::new();
    fs::write(lab.dir.path().join("outside.json"), "{}").unwrap();
    for path in [
        lab.dir.path().join("outside.json"),
        lab.root.join("../outside.json"),
        "../outside.json".into(),
    ] {
        for source_type in [SourceType::File, SourceType::Directory] {
            let mut request = lab.request(source_type, &path);
            request.declared_filename = "x".into();
            lab.assert_refused(&lab.run(&request), Reason::PathTraversal, None);
        }
    }
}

#[test]
fn relative_references_resolve_under_the_root() {
    let lab = Lab::new();
    lab.write("sub/a.json", "{}");
    let bundle = lab.run(&lab.request(SourceType::File, Path::new("sub/a.json")));
    lab.assert_accepted(&bundle, b"{}");
    assert_eq!(bundle.manifest.normalized_relative_path, "sub/a.json");
}

#[test]
fn device_and_special_files_are_rejected_without_blocking() {
    let lab = Lab::new();
    let mut request = lab.request(SourceType::File, Path::new("/dev/zero"));
    request.authorization.authorized_root = Some("/dev".into());
    lab.assert_refused(&lab.run(&request), Reason::SpecialFile, None);

    let pipe = lab.root.join("pipe");
    make_fifo(&pipe);
    let bundle = lab.run(&lab.request(SourceType::File, &pipe));
    lab.assert_refused(&bundle, Reason::SpecialFile, None);
}

fn make_fifo(path: &Path) {
    use rustix::fs::{mknodat, FileType, Mode, CWD};
    mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
}

// -------------------- Directories --------------------

#[test]
fn directory_children_are_stored_or_refused_one_by_one() {
    let lab = Lab::new();
    lab.write("b.json", r#"{"b":1}"#);
    lab.write("a/z.csv", "h,i\n1,2\n");
    lab.write("a/bad.json", format!("{{\"a\":\"{MARKER}\""));
    lab.write("notes.txt~", MARKER);
    let outside = lab.dir.path().join("outside.json");
    fs::write(&outside, MARKER).unwrap();
    symlink(&outside, lab.root.join("escape.json")).unwrap();
    symlink("nowhere", lab.root.join("broken")).unwrap();
    make_fifo(&lab.root.join("pipe"));
    let _socket = std::os::unix::net::UnixListener::bind(lab.root.join("sock")).unwrap();

    let bundle = lab.tree();
    let result = &bundle.result;
    assert_eq!(result.lifecycle_state, IntakeState::Accepted);
    assert_eq!(
        result.validation_status,
        ValidationStatus::PassedWithWarnings
    );
    assert_eq!(lab.stored_count(), 2);
    let children = &bundle.manifest.child_entries;
    let paths: Vec<_> = children
        .iter()
        .map(|c| c.normalized_member_path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "a",
            "a/bad.json",
            "a/z.csv",
            "b.json",
            "broken",
            "escape.json",
            "notes.txt~",
            "pipe",
            "sock"
        ]
    );
    assert!(children
        .iter()
        .all(|c| c.parent_artifact_id == result.artifact_id));

    for path in ["b.json", "a/z.csv"] {
        let entry = child(children, path);
        let id = EntityId::parse(entry.artifact_id.as_deref().unwrap()).unwrap();
        let stored = lab.vault().retrieve_artifact(id, "analyst-test").unwrap();
        assert_eq!(stored, fs::read(lab.root.join(path)).unwrap());
        let manifest = lab
            .cfg
            .manifest_path(entry.manifest_reference.as_deref().unwrap());
        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(manifest).unwrap()).unwrap();
        assert_eq!(
            manifest["parent_artifact_id"],
            *result.artifact_id.as_ref().unwrap()
        );
        assert_eq!(manifest["normalized_relative_path"], path);
    }

    let bad = child(children, "a/bad.json");
    assert_eq!(bad.quarantine_status, QuarantineStatus::Pending);
    assert_eq!(bad.quarantine_reason, Some(Reason::MalformedJson));
    assert!(bad.quarantine_id.is_some());
    for (path, reason, detail) in [
        ("escape.json", Reason::UnsafeSymlink, "escaping"),
        ("broken", Reason::UnsafeSymlink, "broken"),
        ("pipe", Reason::SpecialFile, "special"),
        ("sock", Reason::SpecialFile, "special"),
    ] {
        let entry = child(children, path);
        assert_eq!(entry.quarantine_reason, Some(reason));
        assert_eq!(entry.quarantine_status, QuarantineStatus::Rejected);
        assert_eq!(entry.member_sha256, None);
        assert!(entry.warnings[0].contains(detail), "{:?}", entry.warnings);
    }
    let ignored = child(children, "notes.txt~");
    assert_eq!(ignored.entry_type, "ignored");
    assert_eq!(ignored.warnings, ["ignored by rule editor_backup_tilde"]);

    lab.assert_recorded(&bundle);
    let chain = read_chain(&lab.cfg.chain_path(&result.intake_request_id)).unwrap();
    let events = |action: &str| chain.iter().filter(|e| e.reason == action).count();
    assert_eq!(events("intake.child.accepted"), 2);
    assert_eq!(events("intake.child.quarantined"), 1);
    assert_eq!(events("intake.child.rejected"), 4);
}

#[test]
fn subdirectory_request_does_not_walk_its_siblings() {
    let lab = Lab::new();
    lab.write("top.json", "{}");
    lab.write("sub/in.json", "{}");
    let bundle = lab.run(&lab.request(SourceType::Directory, &lab.root.join("sub")));
    assert_eq!(bundle.manifest.child_entries.len(), 1);
    child(&bundle.manifest.child_entries, "in.json");
}

#[test]
fn directory_with_nothing_acceptable_is_rejected() {
    let lab = Lab::new();
    lab.write("a.json", format!("{{{MARKER}"));
    let bundle = lab.tree();
    lab.assert_refused(&bundle, Reason::MalformedJson, None);
    // What was found is still reported.
    assert_eq!(bundle.manifest.child_entries.len(), 1);
}

#[test]
fn unreadable_entries_are_reported() {
    let lab = Lab::new();
    lab.write("ok.json", "{}");
    let file = lab.write("locked.json", "{}");
    lab.write("sealed/a.json", "{}");
    let sealed = lab.root.join("sealed");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&file).is_ok() {
        eprintln!("skipped: this user bypasses file permissions");
        return;
    }
    let bundle = lab.tree();
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    for path in ["locked.json", "sealed"] {
        let entry = child(&bundle.manifest.child_entries, path);
        assert_eq!(entry.quarantine_reason, Some(Reason::UnauthorizedSource));
    }
}

#[test]
fn non_utf8_and_separator_names_are_refused() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let lab = Lab::new();
    lab.write("ok.json", "{}");
    fs::write(lab.root.join(OsStr::from_bytes(b"\xff.json")), "{}").unwrap();
    fs::write(lab.root.join("a\\b.json"), "{}").unwrap();
    let bundle = lab.tree();
    let children = &bundle.manifest.child_entries;
    let reasons: Vec<_> = children
        .iter()
        .filter_map(|c| c.quarantine_reason)
        .collect();
    assert_eq!(reasons, [Reason::PathTraversal, Reason::InvalidEncoding]);
    assert_eq!(lab.stored_count(), 1);
}

/// Swap a file, and its parent directory, for links to a secret while intake runs.
#[test]
fn concurrent_substitution_never_reads_outside_the_root() {
    let lab = Lab::new();
    lab.write("sub/a.json", "{}");
    lab.write("keep.json", "{}");
    let secret = lab.dir.path().join("secret");
    fs::create_dir(&secret).unwrap();
    let body = format!("{{\"a\":\"{MARKER}\"}}");
    fs::write(secret.join("a.json"), &body).unwrap();

    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (sub, hidden) = (lab.root.join("sub"), lab.dir.path().join("hidden"));
            while !stop.load(Ordering::Relaxed) {
                fs::rename(&sub, &hidden).unwrap();
                symlink(&secret, &sub).unwrap();
                std::thread::yield_now();
                fs::remove_file(&sub).unwrap();
                fs::rename(&hidden, &sub).unwrap();
                fs::remove_file(sub.join("a.json")).unwrap();
                symlink(secret.join("a.json"), sub.join("a.json")).unwrap();
                std::thread::yield_now();
                fs::remove_file(sub.join("a.json")).unwrap();
                fs::write(sub.join("a.json"), "{}").unwrap();
            }
        });
        let digest = hideeyesaw_artifact_intake::sha256_hex(body.as_bytes());
        for _ in 0..150 {
            let bundle = lab.tree();
            lab.assert_recorded(&bundle);
            assert!(bundle
                .manifest
                .child_entries
                .iter()
                .all(|c| c.member_sha256.as_deref() != Some(&digest)));
        }
        stop.store(true, Ordering::Relaxed);
    });
}

// -------------------- Vault hand-off --------------------

#[test]
fn nothing_is_accepted_without_a_vault() {
    let mut lab = Lab::new();
    let path = lab.write("a.json", "{}");
    let request = lab.request(SourceType::File, &path);
    let missing = lab.dir.path().join("missing-vault");
    for vault_root in [None, Some(missing.clone())] {
        lab.cfg.vault_root = vault_root;
        let bundle = lab.run(&request);
        assert_eq!(bundle.result.lifecycle_state, IntakeState::Failed);
        assert_eq!(bundle.result.artifact_id, None);
        assert_eq!(bundle.result.quarantine_reason, None);
        assert_eq!(bundle.result.errors.len(), 1);
        lab.assert_recorded(&bundle);
    }
    assert!(!missing.exists());
}

#[test]
fn encrypted_vault_needs_its_own_key_and_round_trips() {
    let mut lab = Lab::new();
    let vault_root = lab.dir.path().join("encrypted");
    let key_file = |name: &str| {
        let path = lab.dir.path().join(name);
        fs::write(&path, KeyMaterial::random().as_bytes()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        Arc::new(MemoryKeyProvider::from_key_file(&path).unwrap())
    };
    let (keys, wrong) = (key_file("right"), key_file("wrong"));
    let reference = hideeyesaw_vault::KeyProvider::key_reference(&*keys).to_string();
    let vault = Vault::initialize_vault(
        &vault_root,
        EncryptionConfig::production_required(reference, "memory"),
        keys.clone(),
        AuditLog::new(),
        1 << 20,
    )
    .unwrap();
    staff(vault.authorization());
    drop(vault);
    lab.cfg.vault_root = Some(vault_root.clone());
    let body = format!("{{\"a\":\"{MARKER}\"}}");
    let path = lab.write("a.json", &body);
    let request = lab.request(SourceType::File, &path);

    assert_eq!(
        lab.run(&request).result.lifecycle_state,
        IntakeState::Failed
    );
    lab.cfg.vault_keys = Some(wrong);
    assert_eq!(
        lab.run(&request).result.lifecycle_state,
        IntakeState::Failed
    );
    lab.cfg.vault_keys = Some(keys.clone());
    let bundle = lab.run(&request);
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);

    let id = EntityId::parse(bundle.result.artifact_id.as_deref().unwrap()).unwrap();
    let mut vault = Vault::open(&vault_root, keys, AuditLog::new(), 1 << 20).unwrap();
    assert_eq!(
        vault.retrieve_artifact(id, "analyst-test").unwrap(),
        body.as_bytes()
    );
    assert_eq!(vault.list_artifacts("analyst-test").unwrap().len(), 1);
}

// -------------------- Quarantine review --------------------

fn review(case_id: &str) -> ReviewAuthorization {
    ReviewAuthorization {
        case_id: case_id.into(),
        actor_id: "reviewer".into(),
        approval_id: None,
        justification: "authorized review".into(),
    }
}

fn quarantined(lab: &Lab) -> (QuarantineStore, String) {
    let auth = &lab.cfg.authorization;
    for (id, role) in [("reviewer", "custodian"), ("approver", "reviewer")] {
        enroll(auth, id, SubjectType::HumanUser, role, "CASE-TEST");
    }
    let bundle = lab.file("a.json", format!("{{\"{MARKER}"));
    let store = QuarantineStore::open(&lab.cfg.quarantine_root).unwrap();
    (store, bundle.result.quarantine_id.unwrap())
}

/// Release with a second person's approval.
fn release(lab: &Lab, store: &QuarantineStore, id: &str) -> Result<QuarantineRecord, IntakeError> {
    let auth = &lab.cfg.authorization;
    let mut review = review("CASE-TEST");
    let Err(IntakeError::ApprovalRequired(approval)) = store.release(auth, id, &review) else {
        panic!("release must need approval");
    };
    auth.approve(&"approver".into(), &approval, "checked", AT)
        .unwrap();
    review.approval_id = Some(approval);
    store.release(auth, id, &review)
}

#[test]
fn review_needs_authorization_and_is_final() {
    let lab = Lab::new();
    let (store, id) = quarantined(&lab);
    let auth = &lab.cfg.authorization;
    assert!(store.release(auth, &id, &review("OTHER-CASE")).is_err());
    let mut unjustified = review("CASE-TEST");
    unjustified.justification = " ".into();
    assert!(store.release(auth, &id, &unjustified).is_err());
    let mut anonymous = review("CASE-TEST");
    anonymous.actor_id = String::new();
    assert!(store.reject(auth, &id, &anonymous).is_err());
    let untouched = store.report(auth, "reviewer").unwrap();
    assert_eq!(untouched.records[0].review_status, ReviewStatus::Pending);

    let released = release(&lab, &store, &id).unwrap();
    assert_eq!(released.review_status, ReviewStatus::AcceptedAfterReview);
    assert_eq!(released.reviewed_by.as_deref(), Some("reviewer"));
    assert!(lab
        .cfg
        .quarantine_root
        .join(&released.content_relative_path)
        .is_file());

    // Repeating the decision changes nothing; reversing it is refused.
    let again = store.release(auth, &id, &review("CASE-TEST")).unwrap();
    assert_eq!(again.audit_event_id, released.audit_event_id);
    assert!(store.reject(auth, &id, &review("CASE-TEST")).is_err());
    let events: Vec<_> = read_chain(&store.chain_path(&id))
        .unwrap()
        .into_iter()
        .map(|event| event.event_type)
        .collect();
    assert_eq!(
        events,
        [ChainEventType::Quarantined, ChainEventType::Released]
    );
    // Release does not make content evidence.
    assert_eq!(lab.stored_count(), 0);
}

#[test]
fn rejection_keeps_content_record_and_chain() {
    let lab = Lab::new();
    let (store, id) = quarantined(&lab);
    let auth = &lab.cfg.authorization;
    let rejected = store.reject(auth, &id, &review("CASE-TEST")).unwrap();
    assert_eq!(rejected.review_status, ReviewStatus::Rejected);
    let path = lab
        .cfg
        .quarantine_root
        .join(&rejected.content_relative_path);
    assert!(path.starts_with(lab.cfg.quarantine_root.join("rejected")));
    assert!(path.is_file());
    assert_eq!(read_chain(&store.chain_path(&id)).unwrap().len(), 2);
    let report = store.report(auth, "reviewer").unwrap();
    assert_eq!((report.pending_count, report.rejected_count), (0, 1));
    assert_eq!(report.records[0].quarantine_reason, Reason::MalformedJson);
}

#[test]
fn tampered_quarantine_is_detected() {
    let lab = Lab::new();
    let (store, id) = quarantined(&lab);
    let content = lab.cfg.quarantine_root.join(format!("pending/{id}.bin"));
    let original = fs::read(&content).unwrap();
    fs::write(&content, "{}").unwrap();
    let err = release(&lab, &store, &id).unwrap_err();
    assert_eq!(err.quarantine_reason(), Some(Reason::IntegrityFailure));

    fs::write(&content, original).unwrap();
    let chain = store.chain_path(&id);
    let text = fs::read_to_string(&chain).unwrap();
    fs::write(&chain, text.replace("analyst-test", "someone-else")).unwrap();
    assert!(release(&lab, &store, &id).is_err());

    fs::write(
        lab.cfg.quarantine_root.join(format!("manifests/{id}.json")),
        "{",
    )
    .unwrap();
    assert!(store.report(&lab.cfg.authorization, "reviewer").is_err());
}

#[test]
fn quarantine_ids_cannot_be_paths() {
    let lab = Lab::new();
    let store = QuarantineStore::open(&lab.cfg.quarantine_root).unwrap();
    for id in [
        "../../vault/x",
        "",
        "/etc/passwd",
        "019B3F1D-0000-7000-8000-000000000000",
    ] {
        let auth = &lab.cfg.authorization;
        for result in [
            store.release(auth, id, &review("CASE-TEST")),
            store.reject(auth, id, &review("CASE-TEST")),
        ] {
            assert!(
                matches!(result, Err(IntakeError::UnsafePath(_))),
                "{id:?}: {result:?}"
            );
        }
    }
}

#[test]
fn quarantine_is_private_and_separate_from_the_vault() {
    let lab = Lab::new();
    let (_, id) = quarantined(&lab);
    let content = lab.cfg.quarantine_root.join(format!("pending/{id}.bin"));
    let mode = fs::metadata(content).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!lab.cfg.quarantine_root.starts_with(&lab.vault_root));
    assert_eq!(lab.stored_count(), 0);
}
