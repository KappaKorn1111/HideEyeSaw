//! Content outside the authorized root must never be copied into quarantine.

use hideeyesaw_artifact_intake::{
    intake_with_recovery, AuthorizationScope, IntakeConfig, IntakeRequest, IntakeState, SourceType,
};
use hideeyesaw_domain::AuditLog;
use std::fs;
use tempfile::tempdir;

#[test]
fn out_of_scope_regular_file_is_rejected_without_being_copied() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("authorized");
    fs::create_dir(&root).unwrap();
    let outside = dir.path().join("outside.json");
    fs::write(&outside, br#"{"outside":true}"#).unwrap();
    let config = IntakeConfig::under_workspace(dir.path().join("workspace")).unwrap();
    let request = IntakeRequest {
        source_type: SourceType::File,
        source_reference: outside.to_string_lossy().into(),
        inline_utf8: None,
        declared_filename: "outside.json".into(),
        declared_media_type: Some("application/json".into()),
        authorization: AuthorizationScope {
            case_id: "CASE-SCOPE".into(),
            actor_id: "analyst".into(),
            authorized_root: Some(root.to_string_lossy().into()),
            allow_encrypted_archives: false,
        },
        acquired_at: None,
        collection_method: "synthetic-fixture".into(),
        notes: None,
    };
    let bundle = intake_with_recovery(&request, &config, &AuditLog::new()).unwrap();
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Rejected);
    assert!(bundle.result.sha256.is_none());
    let pending = config.quarantine_root.join("pending");
    assert_eq!(fs::read_dir(pending).unwrap().count(), 0);
}
