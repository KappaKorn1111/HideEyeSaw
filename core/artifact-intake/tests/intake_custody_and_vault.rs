//! Lifecycle, custody, manifest, quarantine review, and vault hand-off guarantees.

mod support;

use hideeyesaw_artifact_intake::{
    intake_with_recovery, load_custody_chain, run_command, IntakeBundle, IntakeCommand,
    IntakeError, IntakeState, QuarantineReason, QuarantineStore, ReviewStatus, SourceType,
};
use hideeyesaw_domain::AuditLog;
use hideeyesaw_vault::{
    validate_chain, ActorType, ChainEventType, ChainOfCustodyEvent, EncryptionConfig, KeyMaterial,
    KeyProvider, MemoryKeyProvider, UnavailableKeyProvider, Vault,
};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use support::{assert_accepted, assert_quarantined, assert_rejected, has_warning, Lab};

const MAX_BYTES: u64 = 1_048_576;

fn chain(lab: &Lab, bundle: &IntakeBundle) -> Vec<ChainOfCustodyEvent> {
    let events = load_custody_chain(
        &lab.config.quarantine_root,
        &bundle.result.intake_request_id,
    )
    .unwrap();
    assert!(validate_chain(&events).valid);
    events
}

fn stored_manifest(lab: &Lab, bundle: &IntakeBundle) -> Value {
    let path = lab
        .config
        .quarantine_root
        .join("manifests")
        .join(format!("{}.intake.json", bundle.result.intake_request_id));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn accepted_intake_records_every_transition_once() {
    let lab = Lab::new();
    let bundle = lab.file("a.json", b"{}");
    assert_accepted(&bundle);
    let events = chain(&lab, &bundle);
    let types: Vec<_> = events.iter().map(|event| event.event_type).collect();
    assert_eq!(
        types,
        [
            ChainEventType::Received,
            ChainEventType::LifecycleTransition,
            ChainEventType::Hashed,
            ChainEventType::LifecycleTransition,
            ChainEventType::LifecycleTransition,
            ChainEventType::Validated,
            ChainEventType::Imported,
        ]
    );
    let states: Vec<_> = events
        .iter()
        .map(|event| event.metadata.as_map()["to_state"].clone())
        .collect();
    let history: Vec<_> = bundle
        .lifecycle
        .history
        .iter()
        .map(|(_, to)| json!(to))
        .collect();
    assert_eq!(states, history);
}

#[test]
fn one_request_id_links_every_record_of_every_outcome() {
    let lab = Lab::new();
    let accepted = lab.file("ok.json", b"{}");
    let quarantined = lab.file("bad.json", b"{");
    let rejected = lab.run(&lab.request(SourceType::Directory, lab.dir.path()));
    assert_accepted(&accepted);
    assert_quarantined(&quarantined, QuarantineReason::MalformedJson);
    assert_rejected(&rejected, QuarantineReason::PathTraversal);

    for bundle in [&accepted, &quarantined, &rejected] {
        let id = &bundle.result.intake_request_id;
        let manifest = stored_manifest(&lab, bundle);
        assert_eq!(manifest, bundle.manifest.to_canonical_value().unwrap());
        assert_eq!(manifest["intake_request_id"], json!(id));
        let reference = format!("custody://intake/{id}");
        assert_eq!(manifest["chain_of_custody_reference"], json!(reference));
        assert_eq!(
            bundle.result.chain_of_custody_reference.as_deref(),
            Some(reference.as_str())
        );
        for event in chain(&lab, bundle) {
            assert_eq!(event.metadata.as_map()["intake_request_id"], json!(id));
        }
    }
    let store = QuarantineStore::open(&lab.config.quarantine_root).unwrap();
    let record = store
        .load_record(quarantined.result.quarantine_id.as_ref().unwrap())
        .unwrap();
    assert_eq!(
        record.intake_request_id,
        quarantined.result.intake_request_id
    );
    assert_eq!(record.detected_type, "application/json");
    assert_eq!(quarantined.result.detected_media_type, "application/json");
}

#[test]
fn incomplete_requests_are_errors_and_leave_no_records() {
    let lab = Lab::new();
    let path = lab.write("a.json", b"{}");
    let good = lab.request(SourceType::File, &path);
    let mut cases = vec![good.clone(); 5];
    cases[0].authorization.case_id = " ".into();
    cases[1].authorization.actor_id = String::new();
    cases[2].collection_method = String::new();
    cases[3].declared_filename = String::new();
    cases[4].source_reference = "x".repeat(2_049);
    for request in cases {
        intake_with_recovery(&request, &lab.config, &AuditLog::new()).unwrap_err();
    }
    let manifests = lab.config.quarantine_root.join("manifests");
    assert_eq!(fs::read_dir(manifests).unwrap().count(), 0);
}

#[test]
fn unsafe_declared_filename_is_rejected() {
    let lab = Lab::new();
    let path = lab.write("a.json", b"{}");
    let mut request = lab.request(SourceType::File, &path);
    request.declared_filename = "../../a.json".into();
    let bundle = lab.run(&request);
    assert_rejected(&bundle, QuarantineReason::PathTraversal);
    assert_eq!(bundle.manifest.normalized_relative_path, "unavailable");
}

#[test]
fn temporary_files_are_removed_after_success_and_failure() {
    let lab = Lab::new();
    let good = support::zip_bytes(&[("a", b"1")], zip::CompressionMethod::Stored);
    assert_accepted(&lab.file("a.zip", &good));
    let bad = support::zip_bytes(
        &[("a", b"1"), ("../b", b"2")],
        zip::CompressionMethod::Stored,
    );
    assert_quarantined(&lab.file("b.zip", &bad), QuarantineReason::PathTraversal);
    let left: Vec<_> = fs::read_dir(&lab.config.temp_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, [".intake-slots"]);
}

// -------------------- Quarantine review --------------------

#[test]
fn review_decisions_extend_the_original_custody_chain() {
    for (decision, event, folder) in [
        (
            ReviewStatus::AcceptedAfterReview,
            ChainEventType::Released,
            "accepted-after-review",
        ),
        (ReviewStatus::Rejected, ChainEventType::Rejected, "rejected"),
    ] {
        let lab = Lab::new();
        let bundle = lab.file("bad.json", b"{");
        let id = bundle.result.quarantine_id.clone().unwrap();
        let store = QuarantineStore::open(&lab.config.quarantine_root).unwrap();
        assert_eq!(store.list_pending().unwrap(), [id.clone()]);
        let before = chain(&lab, &bundle).len();
        let review = |justification: &str| match decision {
            ReviewStatus::Rejected => store.reject(&id, "reviewer", justification),
            _ => store.release(&id, "reviewer", justification),
        };
        assert!(matches!(review("  "), Err(IntakeError::Unauthorized(_))));
        assert_eq!(chain(&lab, &bundle).len(), before);

        let record = review("reviewed").unwrap();
        assert_eq!(record.review_status, decision);
        let events = chain(&lab, &bundle);
        assert_eq!(events.len(), before + 1);
        let last = events.last().unwrap();
        assert_eq!(
            (last.event_type, last.actor_id.as_str()),
            (event, "reviewer")
        );
        assert_eq!(last.actor_type, ActorType::Human);
        let moved = lab.config.quarantine_root.join(folder);
        assert_eq!(fs::read(moved.join(format!("{id}.bin"))).unwrap(), b"{");
        assert_eq!(lab.pending(), 0);

        // A repeated decision changes nothing; the opposite one is refused.
        review("again").unwrap();
        assert_eq!(chain(&lab, &bundle).len(), before + 1);
        let opposite = match decision {
            ReviewStatus::Rejected => store.release(&id, "reviewer", "x"),
            _ => store.reject(&id, "reviewer", "x"),
        };
        assert!(matches!(opposite, Err(IntakeError::Unauthorized(_))));
    }
}

#[test]
fn tampered_quarantine_content_cannot_be_released() {
    let lab = Lab::new();
    let id = lab.file("bad.json", b"{").result.quarantine_id.unwrap();
    let content = lab
        .config
        .quarantine_root
        .join("pending")
        .join(format!("{id}.bin"));
    fs::write(&content, b"tampered").unwrap();
    let store = QuarantineStore::open(&lab.config.quarantine_root).unwrap();
    assert!(matches!(
        store.release(&id, "reviewer", "ok"),
        Err(IntakeError::HashMismatch { .. })
    ));
    assert!(content.exists());
}

#[test]
fn broken_custody_chain_blocks_review() {
    let lab = Lab::new();
    let bundle = lab.file("bad.json", b"{");
    let event = lab
        .config
        .quarantine_root
        .join("audit/custody")
        .join(&bundle.result.intake_request_id)
        .join("00000001.json");
    let text = fs::read_to_string(&event).unwrap();
    fs::write(&event, text.replace("analyst", "intruder")).unwrap();
    let store = QuarantineStore::open(&lab.config.quarantine_root).unwrap();
    let id = bundle.result.quarantine_id.unwrap();
    assert!(store.release(&id, "reviewer", "ok").is_err());
    assert_eq!(lab.pending(), 1);
}

#[test]
fn quarantine_id_cannot_be_a_path() {
    let lab = Lab::new();
    let store = QuarantineStore::open(&lab.config.quarantine_root).unwrap();
    assert!(matches!(
        store.load_record("../../outside"),
        Err(IntakeError::UnsafePath(_))
    ));
}

// -------------------- Vault --------------------

fn key(reference: &str, byte: u8) -> Arc<dyn KeyProvider> {
    let material = KeyMaterial::from_bytes(&[byte; 32]).unwrap();
    Arc::new(MemoryKeyProvider::new(reference, material, 1))
}

fn encrypted_vault(lab: &Lab) -> PathBuf {
    let root = lab.dir.path().join("vault");
    Vault::initialize_vault(
        &root,
        EncryptionConfig::production_required("vault-key", "memory"),
        key("vault-key", 1),
        AuditLog::new(),
        MAX_BYTES,
    )
    .unwrap();
    root
}

fn with_vault(mut lab: Lab, root: PathBuf, keys: Arc<dyn KeyProvider>, plaintext: bool) -> Lab {
    lab.config = lab.config.with_vault_handoff(root, keys, plaintext);
    lab
}

#[test]
fn accepted_content_is_readable_after_reopening_the_vault_with_the_same_key() {
    let lab = Lab::new();
    let root = encrypted_vault(&lab);
    let lab = with_vault(lab, root.clone(), key("vault-key", 1), false);
    let content = br#"{"marker":"stored-encrypted"}"#;
    let bundle = lab.file("a.json", content);
    assert_accepted(&bundle);
    let events = chain(&lab, &bundle);
    let stored = events
        .iter()
        .find(|event| event.event_type == ChainEventType::Stored)
        .expect("stored event");
    let id = bundle.result.artifact_id.as_ref().unwrap();
    assert_eq!(
        stored.destination_reference.as_deref(),
        Some(format!("vault://artifact/{id}").as_str())
    );

    let mut vault = Vault::open(&root, key("vault-key", 1), AuditLog::new(), MAX_BYTES).unwrap();
    let artifact = vault.list_artifacts().unwrap().remove(0);
    assert_eq!(&artifact.id.to_string(), id);
    let bytes = vault.retrieve_artifact(artifact.id, "reviewer").unwrap();
    assert_eq!(bytes, content);
}

#[test]
fn vault_failures_quarantine_instead_of_accepting() {
    let plaintext_vault = |lab: &Lab| {
        let root = lab.dir.path().join("vault");
        Vault::initialize_vault(
            &root,
            EncryptionConfig::synthetic_fixture_plaintext(),
            key("vault-key", 1),
            AuditLog::new(),
            MAX_BYTES,
        )
        .unwrap();
        root
    };
    type Setup<'a> = (
        &'a str,
        Box<dyn Fn(&Lab) -> PathBuf>,
        Arc<dyn KeyProvider>,
        &'a str,
    );
    let cases: [Setup<'_>; 4] = [
        (
            "missing vault",
            Box::new(|lab| lab.dir.path().join("absent")),
            key("vault-key", 1),
            "not initialized",
        ),
        (
            "existing plaintext vault",
            Box::new(plaintext_vault),
            key("vault-key", 1),
            "not encrypted",
        ),
        (
            "unavailable key",
            Box::new(encrypted_vault),
            Arc::new(UnavailableKeyProvider::new("vault-key")),
            "unavailable",
        ),
        (
            "other key reference",
            Box::new(encrypted_vault),
            key("other-key", 1),
            "key reference",
        ),
    ];
    for (name, setup, keys, message) in cases {
        let lab = Lab::new();
        let root = setup(&lab);
        let existed = root.exists();
        let lab = with_vault(lab, root.clone(), keys, false);
        let bundle = lab.file("a.json", b"{}");
        println!("{name}: {:?}", bundle.result.errors);
        assert_quarantined(&bundle, QuarantineReason::IntegrityFailure);
        assert!(bundle.result.errors[0].contains(message), "{name}");
        assert!(bundle.result.artifact_id.is_none());
        assert_eq!(root.exists(), existed, "{name}: vault must not be created");
        assert!(chain(&lab, &bundle)
            .iter()
            .all(|event| event.event_type != ChainEventType::Stored));
    }
}

#[test]
fn plaintext_vault_needs_the_explicit_fixture_flag() {
    let lab = Lab::new();
    let root = lab.dir.path().join("vault");
    let lab = with_vault(lab, root, key("fixture", 1), true);
    assert_accepted(&lab.file("a.json", b"{}"));
}

#[test]
fn directory_intake_states_that_the_vault_holds_no_contents() {
    let lab = Lab::new();
    lab.write("a.txt", b"a");
    let root = encrypted_vault(&lab);
    let lab = with_vault(lab, root, key("vault-key", 1), false);
    let bundle = lab.directory(&lab.root());
    assert_accepted(&bundle);
    assert!(has_warning(&bundle, "not stored in the vault"));
}

#[test]
fn cli_vault_handoff_is_refused_without_the_fixture_flag() {
    let lab = Lab::new();
    let path = lab.write("a.json", b"{}");
    let result = run_command(IntakeCommand::IntakeArtifact {
        workspace: lab.dir.path().join("workspace"),
        request: Box::new(lab.request(SourceType::File, &path)),
        use_test_limits: false,
        vault_root: Some(lab.dir.path().join("vault")),
        allow_plaintext_synthetic_fixtures: false,
    });
    assert!(!result.ok);
    assert!(!lab.dir.path().join("vault").exists());
}

#[test]
fn failed_persistence_is_reported_as_failed() {
    let lab = Lab::new();
    let bundle = lab.run(&lab.request(SourceType::File, &lab.root().join("missing.json")));
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Failed);
    assert!(bundle.result.quarantine_id.is_none());
    assert_eq!(
        stored_manifest(&lab, &bundle)["validation_status"],
        "failed"
    );
}
