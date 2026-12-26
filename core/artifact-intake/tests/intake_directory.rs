//! Directory scope, link, special-file, and time-of-check/time-of-use defences.
#![cfg(unix)]

mod support;

use hideeyesaw_artifact_intake::path_safety::{DirFd, FsObjectKind, ScopedSource};
use hideeyesaw_artifact_intake::{load_custody_chain, IntakeError, QuarantineReason, SourceType};
use hideeyesaw_vault::ChainEventType;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use support::{assert_accepted, assert_rejected, Lab};

fn paths(bundle: &hideeyesaw_artifact_intake::IntakeBundle) -> Vec<&str> {
    bundle
        .manifest
        .child_entries
        .iter()
        .map(|child| child.normalized_member_path.as_str())
        .collect()
}

fn reason(error: &IntakeError) -> Option<QuarantineReason> {
    error.quarantine_reason()
}

#[test]
fn only_the_requested_subdirectory_is_walked() {
    let lab = Lab::new();
    lab.write("sibling/secret.txt", b"out of scope");
    lab.write("top.txt", b"out of scope");
    lab.write("wanted/z.txt", b"z");
    lab.write("wanted/nested/a.txt", b"a");
    let bundle = lab.directory(&lab.root().join("wanted"));
    assert_accepted(&bundle);
    assert_eq!(paths(&bundle), ["nested", "nested/a.txt", "z.txt"]);
    assert_eq!(
        bundle.manifest.format_metadata["traversal_mode"],
        json!("openat_nofollow")
    );
}

#[test]
fn directory_outside_or_linked_out_of_the_root_is_rejected() {
    let lab = Lab::new();
    let outside = lab.dir.path().join("outside");
    fs::create_dir_all(outside.join("inner")).unwrap();
    fs::write(outside.join("inner/secret.txt"), b"secret").unwrap();
    assert_rejected(&lab.directory(&outside), QuarantineReason::PathTraversal);

    symlink(&outside, lab.root().join("link")).unwrap();
    assert_rejected(
        &lab.directory(&lab.root().join("link")),
        QuarantineReason::UnsafeSymlink,
    );
    // The link is in the middle of the path, so the resolved parent is outside.
    assert_rejected(
        &lab.directory(&lab.root().join("link/inner")),
        QuarantineReason::PathTraversal,
    );
    assert_eq!(lab.pending(), 0);
}

#[test]
fn directory_intake_requires_an_authorized_root() {
    let lab = Lab::new();
    let mut request = lab.request(SourceType::Directory, &lab.root());
    request.authorization.authorized_root = None;
    assert_rejected(&lab.run(&request), QuarantineReason::UnauthorizedSource);
}

#[test]
fn symlinks_are_rejected_without_copying_their_targets() {
    let secret_text = "outside-secret-marker";
    for (link, target_exists) in [("escape", true), ("broken", false), ("~$hidden.tmp", true)] {
        let lab = Lab::new();
        let target = lab.dir.path().join("outside.txt");
        if target_exists {
            fs::write(&target, secret_text).unwrap();
        }
        lab.write("tree/ok.txt", b"ok");
        symlink(&target, lab.root().join("tree").join(link)).unwrap();

        let bundle = lab.directory(&lab.root().join("tree"));
        assert_rejected(&bundle, QuarantineReason::UnsafeSymlink);
        assert_eq!(lab.pending(), 0);

        let chain = load_custody_chain(
            &lab.config.quarantine_root,
            &bundle.result.intake_request_id,
        )
        .unwrap();
        let child = chain
            .iter()
            .find(|event| event.destination_reference.as_deref() == Some(link))
            .expect("custody event for the rejected child");
        assert_eq!(child.event_type, ChainEventType::Rejected);
        assert!(!serde_json::to_string(&chain).unwrap().contains(secret_text));
    }
}

#[test]
fn symlinked_file_source_is_rejected_without_reading_it() {
    let lab = Lab::new();
    let target = lab.dir.path().join("outside.json");
    fs::write(&target, b"{}").unwrap();
    let link = lab.root().join("link.json");
    symlink(&target, &link).unwrap();
    let bundle = lab.run(&lab.request(SourceType::File, &link));
    assert_rejected(&bundle, QuarantineReason::UnsafeSymlink);
    assert_eq!(lab.pending(), 0);
}

#[test]
fn fifo_is_rejected_without_blocking() {
    let lab = Lab::new();
    let fifo = lab.root().join("pipe");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    assert_rejected(&lab.directory(&lab.root()), QuarantineReason::SpecialFile);
    assert_rejected(
        &lab.run(&lab.request(SourceType::File, &fifo)),
        QuarantineReason::SpecialFile,
    );
}

#[test]
fn device_file_is_rejected() {
    let lab = Lab::new();
    let mut request = lab.request(SourceType::File, std::path::Path::new("/dev/null"));
    request.authorization.authorized_root = Some("/dev".into());
    assert_rejected(&lab.run(&request), QuarantineReason::SpecialFile);
}

#[test]
fn unreadable_entries_are_rejected() {
    for name in ["locked.txt", "locked-dir"] {
        let lab = Lab::new();
        let path = lab.root().join(name);
        if name == "locked-dir" {
            fs::create_dir(&path).unwrap();
        } else {
            fs::write(&path, b"x").unwrap();
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&path).is_ok() {
            eprintln!("skipped: this user bypasses file permissions");
            return;
        }
        let bundle = lab.directory(&lab.root());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert_rejected(&bundle, QuarantineReason::UnauthorizedSource);
    }
}

#[test]
fn accepted_children_each_have_a_custody_event() {
    let lab = Lab::new();
    lab.write("a.txt", b"a");
    lab.write("sub/b.txt", b"b");
    let bundle = lab.directory(&lab.root());
    assert_accepted(&bundle);
    let chain = load_custody_chain(
        &lab.config.quarantine_root,
        &bundle.result.intake_request_id,
    )
    .unwrap();
    let children: Vec<_> = chain
        .iter()
        .filter(|event| event.event_type == ChainEventType::Imported)
        .filter_map(|event| event.destination_reference.as_deref())
        .collect();
    assert_eq!(children, paths(&bundle));
}

#[test]
fn file_modified_while_being_read_is_refused() {
    let lab = Lab::new();
    let path = lab.write("a.txt", b"original");
    for change in ["append", "same-size"] {
        let opened = ScopedSource::resolve(Some(&lab.root()), &path)
            .unwrap()
            .open_file()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let mut changed = false;
        let error = opened
            .read_stable(1_024, |_| {
                if std::mem::replace(&mut changed, true) {
                    return Ok(());
                }
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .append(change == "append")
                    .open(&path)
                    .unwrap();
                file.write_all(b"REPLACED").unwrap();
                Ok(())
            })
            .unwrap_err();
        assert_eq!(
            reason(&error),
            Some(QuarantineReason::IntegrityFailure),
            "{change}"
        );
        fs::write(&path, b"original").unwrap();
    }
}

#[test]
fn entry_swapped_for_a_symlink_after_classification_is_not_followed() {
    let lab = Lab::new();
    let secret = lab.dir.path().join("secret");
    fs::create_dir(&secret).unwrap();
    fs::write(secret.join("s.txt"), b"secret").unwrap();
    lab.write("file", b"x");
    fs::create_dir(lab.root().join("dir")).unwrap();
    let root = DirFd::open(&lab.root()).unwrap();
    assert_eq!(root.child_kind("file").unwrap(), FsObjectKind::File);
    assert_eq!(root.child_kind("dir").unwrap(), FsObjectKind::Dir);

    fs::remove_file(lab.root().join("file")).unwrap();
    symlink(secret.join("s.txt"), lab.root().join("file")).unwrap();
    fs::remove_dir(lab.root().join("dir")).unwrap();
    symlink(&secret, lab.root().join("dir")).unwrap();

    assert_eq!(
        reason(&root.open_file("file").unwrap_err()),
        Some(QuarantineReason::UnsafeSymlink)
    );
    let error = root.open_subdir("dir").unwrap_err();
    assert!(matches!(
        reason(&error),
        Some(QuarantineReason::UnsafeSymlink | QuarantineReason::SuspiciousStructure)
    ));
}

#[test]
fn open_directory_is_unaffected_when_its_path_is_replaced() {
    let lab = Lab::new();
    lab.write("dir/inside.txt", b"inside");
    let secret = lab.dir.path().join("secret");
    fs::create_dir(&secret).unwrap();
    fs::write(secret.join("secret.txt"), b"secret").unwrap();

    let opened = DirFd::open(&lab.root())
        .unwrap()
        .open_subdir("dir")
        .unwrap();
    fs::rename(lab.root().join("dir"), lab.root().join("moved")).unwrap();
    symlink(&secret, lab.root().join("dir")).unwrap();
    assert_eq!(opened.read_names(10).unwrap(), ["inside.txt"]);
}

#[test]
fn child_names_cannot_address_other_directories() {
    let lab = Lab::new();
    let root = DirFd::open(&lab.root()).unwrap();
    for name in ["..", ".", "a/b", "/etc/passwd", ""] {
        assert!(root.open_file(name).is_err(), "{name}");
        assert!(root.open_subdir(name).is_err(), "{name}");
    }
}
