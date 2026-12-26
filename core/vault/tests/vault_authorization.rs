//! Every vault operation is authorized against the vault's own records.

use hideeyesaw_domain::{
    ArtifactKind, ArtifactSourceType, AuditLog, Confidence, EntityId, Evidence, EvidenceLifecycle,
    EvidenceLocation, EvidenceType, Labels, LocationKind, Metadata, Observation, Provenance,
    SchemaVersion, Sha256Hex, EVIDENCE_TYPE,
};
use hideeyesaw_policy::{AuthError, Caller, DecisionQuery, EnforcementPoint, SubjectType};
use hideeyesaw_vault::{
    run_command, ActorType, ChainEventType, EncryptionConfig, IngestRequest, KeyMaterial,
    MemoryKeyProvider, TimestampQuality, Vault, VaultCommand, VaultError,
};
use std::fmt::Debug;
use std::path::Path;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};

const AT: EnforcementPoint = EnforcementPoint::Service;
const MAX: u64 = 1024 * 1024;

fn keys() -> Arc<MemoryKeyProvider> {
    Arc::new(MemoryKeyProvider::new("test-key", KeyMaterial::random(), 1))
}

fn initialize(root: &Path) -> Result<Vault, VaultError> {
    Vault::initialize_vault(
        root,
        EncryptionConfig::synthetic_fixture_plaintext(),
        keys(),
        AuditLog::new(),
        MAX,
    )
}

fn grant(vault: &Vault, id: &str, kind: SubjectType, roles: &[&str], case: &str) {
    let auth = vault.authorization();
    let roles: Vec<String> = roles.iter().map(ToString::to_string).collect();
    let cases = [case.to_string()];
    auth.register_subject(&"admin-a".into(), id, kind, AT)
        .unwrap();
    let Err(AuthError::ApprovalRequired(approval)) =
        auth.grant(&"admin-a".into(), id, &roles, &cases, AT)
    else {
        panic!("granting access must need approval");
    };
    auth.approve(&"admin-b".into(), &approval, "enrolment", AT)
        .unwrap();
    let caller = Caller::with_approval("admin-a", approval);
    auth.grant(&caller, id, &roles, &cases, AT).unwrap();
}

/// Vault with staff on case A, an analyst on case B, and an ingest service.
fn vault() -> (TempDir, Vault) {
    let dir = tempdir().unwrap();
    let vault = initialize(&dir.path().join("vault")).unwrap();
    vault
        .authorization()
        .bootstrap(&["admin-a".into(), "admin-b".into()])
        .unwrap();
    let human = SubjectType::HumanUser;
    grant(&vault, "analyst", human, &["analyst"], "A");
    grant(&vault, "custodian", human, &["custodian"], "A");
    grant(&vault, "reviewer", human, &["reviewer"], "A");
    grant(&vault, "other", human, &["analyst", "custodian"], "B");
    grant(
        &vault,
        "ingest-service",
        SubjectType::ServiceIdentity,
        &["ingest_service"],
        "A",
    );
    (dir, vault)
}

fn request(actor: &str, scope: &str, bytes: &[u8]) -> IngestRequest {
    IngestRequest {
        filename: "sample.txt".into(),
        media_type: "text/plain".into(),
        artifact_type: ArtifactKind::ResearchMetadata,
        size_bytes: bytes.len() as u64,
        sha256: Sha256Hex::hash_bytes(bytes),
        source_type: ArtifactSourceType::TestFixture,
        source_reference: "fixtures/sample.txt".into(),
        acquired_at: Some(chrono::Utc::now()),
        acquired_at_quality: TimestampQuality::Exact,
        collection_method: "fixture-load".into(),
        collected_by: "whoever the caller claims".into(),
        authorization_scope: scope.into(),
        acquisition_tool: "test".into(),
        acquisition_tool_version: "0.1.0".into(),
        acquisition_host_reference: "ci".into(),
        caller: actor.into(),
        notes: None,
        labels: Labels::default(),
    }
}

fn ingest(vault: &mut Vault, actor: &str, scope: &str, bytes: &[u8]) -> EntityId {
    vault
        .ingest_artifact(&request(actor, scope, bytes), bytes)
        .unwrap()
        .artifact
        .id
}

fn evidence(artifact_id: EntityId) -> Evidence {
    let now = chrono::Utc::now();
    Evidence {
        id: EntityId::new_v7(),
        entity_type: EVIDENCE_TYPE.into(),
        schema_version: SchemaVersion::v1(),
        created_at: now,
        updated_at: now,
        lifecycle_state: EvidenceLifecycle::Reviewed,
        labels: Labels::default(),
        metadata: Metadata::empty(),
        artifact_id,
        evidence_type: EvidenceType::FileObservation,
        location: EvidenceLocation {
            kind: LocationKind::Path,
            value: "sample.txt".into(),
        },
        observed_at: now,
        observation: Observation {
            summary: "synthetic".into(),
            derived: false,
            details: None,
        },
        provenance: Provenance {
            source: "fixtures/sample.txt".into(),
            method: "fixture-load".into(),
            recorded_at: now,
            actor_id: Some("analyst".into()),
            notes: None,
        },
        confidence: Confidence::new(0.9).unwrap(),
        case_id: None,
        related_entity_ids: None,
        source_record_id: None,
        content_digest: None,
        redaction_status: None,
        supersedes_id: None,
        correction_reason: None,
        sealed_at: None,
        sealed_record_hash: None,
        previous_seal_hash: None,
    }
}

fn denied<T: Debug>(result: Result<T, VaultError>) {
    let err = result.unwrap_err();
    assert!(matches!(err, VaultError::PolicyDenied(_)), "{err:?}");
}

fn approval<T: Debug>(result: Result<T, VaultError>) -> String {
    match result.unwrap_err() {
        VaultError::ApprovalRequired(id) => id,
        other => panic!("expected an approval request, got {other:?}"),
    }
}

fn chain_length(vault: &Vault, id: EntityId) -> usize {
    vault
        .rebuild_read_only_index(id, "custodian")
        .unwrap()
        .len()
}

#[test]
fn a_vault_without_administrators_denies_everyone() {
    let dir = tempdir().unwrap();
    let mut vault = initialize(&dir.path().join("vault")).unwrap();
    denied(vault.inspect_vault("admin-a"));
    denied(vault.ingest_artifact(&request("analyst", "A", b"x"), b"x"));
}

#[test]
fn members_of_other_cases_and_strangers_are_refused_everywhere() {
    let (_dir, mut vault) = vault();
    let id = ingest(&mut vault, "analyst", "case:A", b"case A only");
    let record = evidence(id);
    vault.store_evidence(&record, "analyst").unwrap();
    let before = chain_length(&vault, id);

    for actor in ["other", "stranger"] {
        denied(vault.ingest_artifact(&request(actor, "A", b"planted"), b"planted"));
        denied(vault.retrieve_artifact(id, actor));
        denied(vault.retrieve_metadata(id, actor));
        denied(vault.verify_artifact(id, actor));
        denied(vault.export_evidence(id, actor, "because", "out.bin"));
        denied(vault.archive_artifact(id, actor));
        denied(vault.validate_chain(id, actor));
        denied(vault.identify_break(id, actor));
        denied(vault.export_chain_report(id, actor));
        denied(vault.rebuild_read_only_index(id, actor));
        denied(vault.store_evidence(&record, actor));
        denied(vault.seal_evidence(record.clone(), actor));
        denied(vault.create_chain_event(
            actor,
            ChainEventType::Accessed,
            Some(id),
            None,
            "forged",
            None,
            None,
        ));
        denied(vault.inspect_vault(actor));
        denied(vault.validate_vault(actor));
        denied(vault.repair_incomplete_ingest(EntityId::new_v7(), actor, "discard"));
        denied(vault.configure_encryption(
            EncryptionConfig::production_required("test-key", "memory"),
            actor,
        ));
        assert!(vault.list_artifacts(actor).unwrap().is_empty());
        assert!(vault.list_evidence(actor).unwrap().is_empty());
        assert!(vault.list_duplicates(actor).unwrap().is_empty());
    }

    assert_eq!(chain_length(&vault, id), before);
    assert_eq!(vault.list_artifacts("analyst").unwrap().len(), 1);
    assert_eq!(vault.list_evidence("analyst").unwrap().len(), 1);

    // Each refusal is in the decision log, including for the unknown subject.
    let auth = vault.authorization();
    for actor in ["other", "stranger"] {
        let query = DecisionQuery {
            subject_id: Some(actor.into()),
            action: None,
            resource_id: None,
            limit: 1000,
        };
        let records = auth.query_decisions(&"admin-a".into(), &query, AT).unwrap();
        assert!(records.len() >= 17, "{actor}: {}", records.len());
    }
}

#[test]
fn roles_limit_what_a_case_member_may_do() {
    let (_dir, mut vault) = vault();
    let id = ingest(&mut vault, "ingest-service", "A", b"content");
    denied(vault.retrieve_artifact(id, "ingest-service"));
    denied(vault.retrieve_artifact(id, "custodian"));
    denied(vault.archive_artifact(id, "analyst"));
    denied(vault.export_evidence(id, "analyst", "because", "out.bin"));
    denied(vault.retrieve_artifact(id, "admin-a"));
    assert_eq!(vault.retrieve_artifact(id, "analyst").unwrap(), b"content");
}

#[test]
fn the_chain_records_the_registered_actor_type() {
    let (_dir, mut vault) = vault();
    let id = ingest(&mut vault, "ingest-service", "A", b"content");
    let event = vault
        .create_chain_event(
            "analyst",
            ChainEventType::Annotated,
            Some(id),
            None,
            "note",
            None,
            None,
        )
        .unwrap();
    assert_eq!(event.actor_type, ActorType::Human);
    let report = vault.export_chain_report(id, "analyst").unwrap();
    let text = report.to_string();
    assert!(text.contains(r#""actor_id":"ingest-service","actor_type":"service""#));
}

#[test]
fn export_approval_covers_one_export_to_one_destination() {
    let (_dir, mut vault) = vault();
    let id = ingest(&mut vault, "analyst", "A", b"content");
    let requested = approval(vault.export_evidence(id, "custodian", "court order", "a.bin"));
    let caller = Caller::with_approval("custodian", requested.clone());
    denied(vault.export_evidence(id, &caller, "court order", "a.bin"));

    let auth = vault.authorization();
    let reason = "checked";
    assert!(auth
        .approve(&"custodian".into(), &requested, reason, AT)
        .is_err());
    assert!(auth
        .approve(&"other".into(), &requested, reason, AT)
        .is_err());
    auth.approve(&"reviewer".into(), &requested, reason, AT)
        .unwrap();

    denied(vault.export_evidence(id, &caller, "court order", "b.bin"));
    denied(vault.export_evidence(id, &caller, "another reason", "a.bin"));
    let stolen = Caller::with_approval("analyst", requested);
    denied(vault.export_evidence(id, stolen, "court order", "a.bin"));
    vault
        .export_evidence(id, &caller, "court order", "a.bin")
        .unwrap();
    denied(vault.export_evidence(id, &caller, "court order", "a.bin"));
}

#[test]
fn quarantined_content_stays_blocked_and_attempts_are_recorded() {
    let (_dir, mut vault) = vault();
    let id = ingest(&mut vault, "analyst", "A", b"original");
    let artifact = vault.retrieve_metadata(id, "analyst").unwrap();
    std::fs::write(vault.root().join(&artifact.storage_reference), b"tampered").unwrap();
    assert!(matches!(
        vault.verify_artifact(id, "analyst"),
        Err(VaultError::IntegrityMismatch(_))
    ));

    let before = chain_length(&vault, id);
    denied(vault.retrieve_artifact(id, "other"));
    denied(vault.retrieve_artifact(id, "stranger"));
    assert_eq!(chain_length(&vault, id), before);
    assert!(matches!(
        vault.retrieve_artifact(id, "analyst"),
        Err(VaultError::IntegrityRejected(_))
    ));
    assert_eq!(chain_length(&vault, id), before + 1);

    denied(vault.retrieve_metadata(id, "analyst"));
    denied(vault.export_evidence(id, "custodian", "because", "out.bin"));
    assert!(vault.retrieve_metadata(id, "custodian").is_ok());
}

#[test]
fn sealed_evidence_cannot_be_replaced_or_forged() {
    let (_dir, mut vault) = vault();
    let first = ingest(&mut vault, "analyst", "A", b"first");
    let second = ingest(&mut vault, "analyst", "A", b"second");
    vault.verify_artifact(first, "analyst").unwrap();
    let record = evidence(first);
    vault.store_evidence(&record, "analyst").unwrap();

    let mut moved = record.clone();
    moved.artifact_id = second;
    assert!(matches!(
        vault.store_evidence(&moved, "analyst"),
        Err(VaultError::Conflict(_))
    ));

    let requested = approval(vault.seal_evidence(record.clone(), "custodian"));
    vault
        .authorization()
        .approve(&"reviewer".into(), &requested, "checked", AT)
        .unwrap();
    let caller = Caller::with_approval("custodian", requested);
    let mut altered = record.clone();
    altered.observation.summary = "altered after approval".into();
    denied(vault.seal_evidence(altered, &caller));
    let sealed = vault.seal_evidence(record.clone(), &caller).unwrap();

    denied(vault.store_evidence(&record, "analyst"));
    let mut replacement = record;
    replacement.artifact_id = second;
    assert!(matches!(
        vault.store_evidence(&replacement, "analyst"),
        Err(VaultError::SealedImmutable(_))
    ));
    let mut forged = sealed.clone();
    forged.id = EntityId::new_v7();
    forged.artifact_id = second;
    assert!(vault.store_evidence(&forged, "analyst").is_err());
    let stored = vault.list_evidence("analyst").unwrap();
    assert_eq!(stored, vec![sealed]);
}

#[test]
fn a_duplicate_does_not_name_an_artifact_of_another_case() {
    let (_dir, mut vault) = vault();
    let original = ingest(&mut vault, "analyst", "A", b"shared");
    let result = vault
        .ingest_artifact(&request("other", "B", b"shared"), b"shared")
        .unwrap();
    assert_eq!(result.canonical_artifact_id, None);
    let report = vault
        .export_chain_report(result.artifact.id, "other")
        .unwrap();
    assert!(!report.to_string().contains(&original.to_string()));
    assert!(vault.list_duplicates("other").unwrap().is_empty());
    denied(vault.retrieve_metadata(original, "other"));
}

#[test]
fn authorization_state_survives_reopening() {
    let (dir, mut vault) = vault();
    let id = ingest(&mut vault, "analyst", "A", b"content");
    let auth = vault.authorization();
    let Err(AuthError::ApprovalRequired(requested)) =
        auth.disable_subject(&"admin-a".into(), "analyst", AT)
    else {
        panic!("disabling a subject must need approval");
    };
    auth.approve(&"admin-b".into(), &requested, "left the team", AT)
        .unwrap();
    drop(vault);

    let root = dir.path().join("vault");
    let mut vault = Vault::open(&root, keys(), AuditLog::new(), MAX).unwrap();
    assert_eq!(vault.retrieve_artifact(id, "analyst").unwrap(), b"content");
    vault
        .authorization()
        .disable_subject(&Caller::with_approval("admin-a", requested), "analyst", AT)
        .unwrap();
    drop(vault);

    let mut vault = Vault::open(&root, keys(), AuditLog::new(), MAX).unwrap();
    denied(vault.retrieve_artifact(id, "analyst"));
    assert!(
        vault
            .authorization()
            .verify_decision_log(&"admin-a".into(), AT)
            .unwrap()
            .valid
    );
}

#[test]
fn an_initialized_vault_cannot_be_initialized_again() {
    let (dir, vault) = vault();
    let root = dir.path().join("vault");
    assert!(matches!(initialize(&root), Err(VaultError::Conflict(_))));
    let again = vault
        .authorization()
        .bootstrap(&["intruder-a".into(), "intruder-b".into()]);
    assert!(again.is_err());
    denied(vault.inspect_vault("intruder-a"));
}

#[test]
fn commands_name_their_caller_and_report_the_approval_to_obtain() {
    let (_dir, mut vault) = vault();
    let id = ingest(&mut vault, "analyst", "A", b"content");
    for anonymous in [
        r#"{"command":"list_artifacts"}"#,
        r#"{"command":"inspect_vault"}"#,
        r#"{"command":"validate_vault"}"#,
    ] {
        assert!(serde_json::from_str::<VaultCommand>(anonymous).is_err());
    }
    let command = serde_json::json!({
        "command": "export_artifact",
        "artifact_id": id,
        "actor_id": "custodian",
        "justification": "court order",
        "dest_relative": "a.bin",
    });
    let result = run_command(&mut vault, serde_json::from_value(command).unwrap());
    let error = result.error.unwrap();
    assert_eq!(error["code"], "vault.approval_required");
    assert!(error["approval_id"].is_string());
}
