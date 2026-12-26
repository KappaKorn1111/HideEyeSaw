//! Regression tests for source containment and vault hand-off.

use hideeyesaw_artifact_intake::{
    intake_with_recovery, AuthorizationScope, IntakeConfig, IntakeRequest, IntakeState, SourceType,
};
use hideeyesaw_domain::{AuditLog, EntityId};
use hideeyesaw_vault::{EncryptionConfig, KeyMaterial, MemoryKeyProvider, Vault};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::tempdir;

const BODY: &str = r#"{"marker":"PLAINTEXT-MARKER"}"#;

fn request(source_type: SourceType, reference: &str, root: Option<&Path>) -> IntakeRequest {
    IntakeRequest {
        source_type,
        source_reference: reference.into(),
        inline_utf8: (source_type == SourceType::Bytes).then(|| BODY.to_string()),
        declared_filename: "a.json".into(),
        declared_media_type: None,
        authorization: AuthorizationScope {
            case_id: "CASE".into(),
            actor_id: "analyst".into(),
            authorized_root: root.map(|r| r.display().to_string()),
            allow_encrypted_archives: false,
        },
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    }
}

fn files_in(path: &Path) -> usize {
    fs::read_dir(path).unwrap().count()
}

#[test]
fn symlinked_source_is_rejected_without_copying_its_target() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("auth");
    fs::create_dir(&root).unwrap();
    let outside = dir.path().join("outside.json");
    fs::write(&outside, BODY).unwrap();
    let link = root.join("link.json");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let cfg = IntakeConfig::under_workspace(dir.path().join("ws")).unwrap();

    for authorized in [Some(root.as_path()), None] {
        let req = request(SourceType::File, link.to_str().unwrap(), authorized);
        let bundle = intake_with_recovery(&req, &cfg, &AuditLog::new()).unwrap();
        assert_eq!(bundle.result.lifecycle_state, IntakeState::Rejected);
        assert_eq!(bundle.result.sha256, None);
    }
    assert_eq!(files_in(&cfg.quarantine_root.join("pending")), 0);
}

#[test]
fn subdirectory_request_does_not_walk_its_siblings() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("auth");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("top.txt"), "1").unwrap();
    fs::write(root.join("sub/in.txt"), "2").unwrap();
    let cfg = IntakeConfig::under_workspace(dir.path().join("ws")).unwrap();
    let req = request(
        SourceType::Directory,
        root.join("sub").to_str().unwrap(),
        Some(&root),
    );
    let bundle = intake_with_recovery(&req, &cfg, &AuditLog::new()).unwrap();
    let paths: Vec<_> = bundle
        .manifest
        .child_entries
        .iter()
        .map(|c| c.normalized_member_path.as_str())
        .collect();
    assert_eq!(paths, ["in.txt"]);
}

#[test]
fn missing_vault_fails_and_is_not_created() {
    let dir = tempdir().unwrap();
    let mut cfg = IntakeConfig::under_workspace(dir.path().join("ws")).unwrap();
    let vault_root = dir.path().join("vault");
    cfg.vault_root = Some(vault_root.clone());
    let req = request(SourceType::Bytes, "inline:a.json", None);
    let bundle = intake_with_recovery(&req, &cfg, &AuditLog::new()).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Failed);
    assert_eq!(bundle.result.artifact_id, None);
    assert!(!vault_root.exists());
}

#[test]
fn encrypted_vault_needs_its_key_and_round_trips() {
    let dir = tempdir().unwrap();
    let vault_root = dir.path().join("vault");
    let keys = Arc::new(MemoryKeyProvider::new("test-ref", KeyMaterial::random(), 1));
    Vault::initialize_vault(
        &vault_root,
        EncryptionConfig::production_required("test-ref", "memory"),
        keys.clone(),
        AuditLog::new(),
        1 << 20,
    )
    .unwrap();
    let mut cfg = IntakeConfig::under_workspace(dir.path().join("ws")).unwrap();
    cfg.vault_root = Some(vault_root.clone());
    let req = request(SourceType::Bytes, "inline:a.json", None);

    let without_key = intake_with_recovery(&req, &cfg, &AuditLog::new()).unwrap();
    assert_eq!(without_key.result.lifecycle_state, IntakeState::Failed);

    cfg.vault_keys = Some(keys.clone());
    let bundle = intake_with_recovery(&req, &cfg, &AuditLog::new()).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Accepted);
    let id = EntityId::parse(bundle.result.artifact_id.as_deref().unwrap()).unwrap();
    let mut vault = Vault::open(&vault_root, keys, AuditLog::new(), 1 << 20).unwrap();
    assert_eq!(
        vault.retrieve_artifact(id, "analyst").unwrap(),
        BODY.as_bytes()
    );
}

#[test]
fn failed_attempt_keeps_its_history_and_saves_its_manifest() {
    let dir = tempdir().unwrap();
    let cfg = IntakeConfig::under_workspace(dir.path()).unwrap();
    let mut req = request(SourceType::Bytes, "inline:a.json", None);
    req.inline_utf8 = Some("{\"a\":".into());
    let audit = AuditLog::new();
    let bundle = intake_with_recovery(&req, &cfg, &audit).unwrap();
    assert_eq!(
        bundle.lifecycle.history.last(),
        Some(&(IntakeState::Parsing, IntakeState::Quarantined))
    );
    let id = &bundle.result.intake_request_id;
    assert!(audit
        .events()
        .iter()
        .all(|e| e.correlation_id.as_ref() == Some(id)));
    assert!(cfg
        .quarantine_root
        .join(format!("manifests/{id}.intake.json"))
        .is_file());
}
