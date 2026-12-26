//! Policy enforcement on intake and quarantine review, against real databases and a real vault.

mod support;

use hideeyesaw_artifact_intake::custody::read_chain;
use hideeyesaw_artifact_intake::{
    authorization_database, run_command, IntakeBundle, IntakeError, IntakeState, QuarantineReason,
    QuarantineStore, ReviewAuthorization, ReviewStatus, SourceType,
};
use hideeyesaw_policy::{
    AuthorizationServices, DecisionEffect, DecisionLogRecord, DecisionQuery, SubjectType,
};
use hideeyesaw_vault::ActorType;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use support::{enroll, Lab, AT, MARKER};

fn run_as(lab: &Lab, actor: &str, case: &str, body: &str) -> IntakeBundle {
    let path = lab.write("a.json", body);
    let mut request = lab.request(SourceType::File, &path);
    request.authorization.actor_id = actor.into();
    request.authorization.case_id = case.into();
    lab.run(&request)
}

fn review(actor: &str) -> ReviewAuthorization {
    ReviewAuthorization {
        case_id: "CASE-TEST".into(),
        actor_id: actor.into(),
        approval_id: None,
        justification: "lab review".into(),
    }
}

/// Everyone who appears in the review tests, and one quarantined object.
fn quarantined(lab: &Lab) -> (QuarantineStore, String) {
    let auth = &lab.cfg.authorization;
    for (id, role, case) in [
        ("custodian", "custodian", "CASE-TEST"),
        ("reviewer", "reviewer", "CASE-TEST"),
        ("other-custodian", "custodian", "CASE-OTHER"),
    ] {
        enroll(auth, id, SubjectType::HumanUser, role, case);
    }
    let bundle = run_as(lab, "analyst-test", "CASE-TEST", &format!("{{\"{MARKER}"));
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Quarantined);
    let store = QuarantineStore::open(&lab.cfg.quarantine_root).unwrap();
    (store, bundle.result.quarantine_id.unwrap())
}

/// Decisions as a separate process would read them from the database file.
fn decisions(lab: &Lab, actor: &str) -> Vec<DecisionLogRecord> {
    let database = authorization_database(&lab.dir.path().join("workspace"));
    let auth = AuthorizationServices::open(database).unwrap();
    let query = DecisionQuery {
        subject_id: Some(actor.into()),
        limit: 100,
        ..DecisionQuery::default()
    };
    auth.query_decisions(&"admin-a".into(), &query, AT).unwrap()
}

#[test]
fn unauthorized_intake_reads_nothing_and_is_logged() {
    let lab = Lab::new();
    // Malformed, so it would be quarantined if anything read it.
    let body = format!("{{\"{MARKER}");
    for (actor, case) in [
        ("stranger", "CASE-TEST"),
        ("admin-a", "CASE-TEST"),
        ("analyst-test", "CASE-OTHER"),
    ] {
        let bundle = run_as(&lab, actor, case, &body);
        lab.assert_refused(&bundle, QuarantineReason::UnauthorizedSource, None);
        assert_eq!(bundle.result.lifecycle_state, IntakeState::Rejected);
        assert_eq!(bundle.result.sha256, None);
        let denied = decisions(&lab, actor).into_iter().any(|entry| {
            entry.action == "evidence.ingest" && entry.decision == DecisionEffect::Deny
        });
        assert!(denied, "{actor} in {case} has no logged denial");
    }

    let bundle = run_as(&lab, "analyst-test", "CASE-TEST", &body);
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Quarantined);
}

#[test]
fn a_workspace_without_administrators_accepts_nothing() {
    let mut lab = Lab::new();
    let fresh = lab.dir.path().join("fresh.db");
    lab.cfg.authorization = AuthorizationServices::open(fresh).unwrap();
    let bundle = run_as(&lab, "analyst-test", "CASE-TEST", "{}");
    lab.assert_refused(&bundle, QuarantineReason::UnauthorizedSource, None);
}

#[test]
fn an_ai_agent_is_held_to_its_grant_and_recorded_as_one() {
    let lab = Lab::new();
    let vault = lab.vault();
    let (_, id) = quarantined(&lab);
    for auth in [&lab.cfg.authorization, vault.authorization()] {
        enroll(
            auth,
            "agent-1",
            SubjectType::AiAgent,
            "analyst",
            "CASE-TEST",
        );
    }
    let auth = &lab.cfg.authorization;
    enroll(
        auth,
        "agent-2",
        SubjectType::AiAgent,
        "custodian",
        "CASE-TEST",
    );

    // Two people let agent-1 add evidence, in this case only.
    let refused = run_as(&lab, "agent-1", "CASE-OTHER", "{}");
    lab.assert_refused(&refused, QuarantineReason::UnauthorizedSource, None);
    let accepted = run_as(&lab, "agent-1", "CASE-TEST", "{}");
    lab.assert_accepted(&accepted, b"{}");
    for bundle in [refused, accepted] {
        let path = lab.cfg.chain_path(&bundle.result.intake_request_id);
        let chain = read_chain(&path).unwrap();
        assert!(chain
            .iter()
            .all(|event| event.actor_type == ActorType::AiAgent && event.actor_id == "agent-1"));
    }

    // No grant lets an agent release quarantined content, so it is not even offered an approval.
    let store = QuarantineStore::open(&lab.cfg.quarantine_root).unwrap();
    let released = store.release(auth, &id, &review("agent-2"));
    assert!(
        matches!(released, Err(IntakeError::Unauthorized(_))),
        "{released:?}"
    );
    let denied = decisions(&lab, "agent-2");
    assert_eq!(denied[0].action, "evidence.release");
    assert_eq!(denied[0].subject_type, "ai_agent");
    assert_eq!(denied[0].decision, DecisionEffect::Deny);
}

#[test]
fn intake_stops_when_its_decision_cannot_be_logged() {
    let lab = Lab::new();
    let database = authorization_database(&lab.dir.path().join("workspace"));
    Connection::open(database)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON decision_log
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )
        .unwrap();
    let bundle = run_as(&lab, "analyst-test", "CASE-TEST", "{}");
    assert_ne!(bundle.result.lifecycle_state, IntakeState::Accepted);
    assert_eq!(bundle.result.sha256, None);
    assert_eq!(lab.stored_count(), 0);
}

#[test]
fn content_reaches_only_a_vault_that_knows_the_actor() {
    let lab = Lab::new();
    // Trusted by the workspace, unknown to the vault.
    enroll(
        &lab.cfg.authorization,
        "newcomer",
        SubjectType::HumanUser,
        "analyst",
        "CASE-TEST",
    );
    let bundle = run_as(&lab, "newcomer", "CASE-TEST", "{}");
    assert_eq!(bundle.result.lifecycle_state, IntakeState::Failed);
    assert_eq!(
        bundle.result.quarantine_reason,
        Some(QuarantineReason::UnauthorizedSource)
    );
    assert_eq!(bundle.result.artifact_id, None);
    assert_eq!(lab.stored_count(), 0);
}

#[test]
fn release_needs_a_custodian_and_a_second_person() {
    let lab = Lab::new();
    let auth = &lab.cfg.authorization;
    let (store, id) = quarantined(&lab);
    for actor in ["analyst-test", "reviewer", "other-custodian", "stranger"] {
        let released = store.release(auth, &id, &review(actor));
        assert!(
            matches!(released, Err(IntakeError::Unauthorized(_))),
            "{actor}: {released:?}"
        );
        assert!(store.reject(auth, &id, &review(actor)).is_err());
    }

    let mut request = review("custodian");
    let Err(IntakeError::ApprovalRequired(approval)) = store.release(auth, &id, &request) else {
        panic!("release must need approval");
    };
    request.approval_id = Some(approval.clone());
    assert!(store.release(auth, &id, &request).is_err());
    auth.approve(&"reviewer".into(), &approval, "checked", AT)
        .unwrap();
    // The approver agreed to one justification.
    let mut changed = request.clone();
    changed.justification = "another reason".into();
    assert!(store.release(auth, &id, &changed).is_err());
    let released = store.release(auth, &id, &request).unwrap();
    assert_eq!(released.review_status, ReviewStatus::AcceptedAfterReview);
    let events = read_chain(&store.chain_path(&id)).unwrap();
    let last = events.last().unwrap();
    assert_eq!(
        (last.actor_type, last.actor_id.as_str()),
        (ActorType::Human, "custodian")
    );
}

#[test]
fn a_report_shows_only_what_the_caller_may_inspect() {
    let lab = Lab::new();
    let auth = &lab.cfg.authorization;
    let (store, id) = quarantined(&lab);
    // A refusal is an error, so that it cannot be mistaken for an empty quarantine.
    for actor in ["analyst-test", "other-custodian", "stranger"] {
        let report = store.report(auth, actor);
        assert!(
            matches!(report, Err(IntakeError::Unauthorized(_))),
            "{actor}: {report:?}"
        );
    }
    let report = store.report(auth, "custodian").unwrap();
    assert_eq!(report.pending_count, 1);
    assert_eq!(report.records[0].quarantine_id, id);
}

#[test]
fn commands_report_the_approval_to_obtain() {
    let lab = Lab::new();
    let (_, id) = quarantined(&lab);
    let run = |command: &Value| run_command(serde_json::from_value(command.clone()).unwrap());
    let workspace = lab.dir.path().join("workspace");
    let mut release = json!({
        "command": "release_quarantine", "workspace": workspace, "quarantine_id": id,
        "review": review("custodian"),
    });
    let refused = run(&release);
    assert!(!refused.ok);
    let approval = refused.error.unwrap()["approval_id"].clone();
    lab.cfg
        .authorization
        .approve(&"reviewer".into(), approval.as_str().unwrap(), "ok", AT)
        .unwrap();
    release["review"]["approval_id"] = approval;
    assert!(run(&release).ok);

    let list = json!({
        "command": "list_quarantine", "workspace": workspace, "actor_id": "custodian",
    });
    assert_eq!(run(&list).result.unwrap()["accepted_after_review_count"], 1);
    let nobody = json!({ "command": "list_quarantine", "workspace": workspace });
    assert!(
        serde_json::from_value::<hideeyesaw_artifact_intake::IntakeCommand>(nobody).is_err(),
        "a command without a caller must not parse"
    );
    assert!(
        fs::read_dir(workspace.join("quarantine/accepted-after-review"))
            .unwrap()
            .count()
            > 0
    );
}
