//! Authorization as services and the CLI use it: real enrolment, approvals,
//! policy lifecycle and logging, with state kept on disk.

use hideeyesaw_domain::{Policy, PolicyEffect, PolicyKind, PolicyLifecycle};
use hideeyesaw_policy::{
    Action, AuthError, AuthorizationEvaluator, AuthorizationRequest, AuthorizationServices, Caller,
    DecisionEffect, DecisionLog, DecisionLogRecord, DecisionQuery, EnforcementPoint, PolicyDraft,
    ReasonCode, ResourceAttributes, ResourceType, SubjectType,
};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;
use tempfile::tempdir;

const AT: EnforcementPoint = EnforcementPoint::Service;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// Run an operation that needs approval: `admin-a` asks, `admin-b` approves,
/// `admin-a` repeats it.
fn approved<T: std::fmt::Debug>(
    auth: &AuthorizationServices,
    operation: impl Fn(&Caller) -> Result<T, AuthError>,
) -> T {
    let approval = needs_approval(operation(&"admin-a".into()));
    auth.approve(&"admin-b".into(), &approval, "checked", AT)
        .unwrap();
    operation(&Caller::with_approval("admin-a", approval)).unwrap()
}

fn needs_approval<T: std::fmt::Debug>(result: Result<T, AuthError>) -> String {
    match result {
        Err(AuthError::ApprovalRequired(id)) => id,
        other => panic!("expected an approval to be required, got {other:?}"),
    }
}

fn enroll(auth: &AuthorizationServices, id: &str, kind: SubjectType, roles: &[&str], case: &str) {
    auth.register_subject(&"admin-a".into(), id, kind, AT)
        .unwrap();
    let (roles, cases) = (strings(roles), strings(&[case]));
    approved(auth, |caller| auth.grant(caller, id, &roles, &cases, AT));
}

fn staffed(auth: &AuthorizationServices) {
    auth.bootstrap(&strings(&["admin-a", "admin-b"])).unwrap();
    let human = SubjectType::HumanUser;
    enroll(auth, "analyst", human, &["analyst"], "A");
    enroll(auth, "custodian", human, &["custodian"], "A");
    enroll(auth, "reviewer", human, &["reviewer"], "A");
    enroll(auth, "outsider", human, &["analyst", "reviewer"], "B");
}

fn services() -> AuthorizationServices {
    let auth = AuthorizationServices::in_memory().unwrap();
    staffed(&auth);
    auth
}

fn evidence(id: &str, case: &str) -> ResourceAttributes {
    ResourceAttributes::new(
        ResourceType::Evidence,
        id,
        "validated",
        chrono::DateTime::UNIX_EPOCH,
    )
    .in_case(case)
}

fn attempt(
    auth: &AuthorizationServices,
    caller: impl Into<Caller>,
    action: Action,
    resource: ResourceAttributes,
) -> Result<(), AuthError> {
    auth.authorize(&caller.into(), action, resource, &[], "test", AT)
        .map(|_| ())
}

fn reason(
    auth: &AuthorizationServices,
    caller: impl Into<Caller>,
    action: Action,
    resource: ResourceAttributes,
) -> ReasonCode {
    auth.decide(&caller.into(), action, resource, &[], "test", AT)
        .reason_code
}

fn draft(action: &str, effect: PolicyEffect) -> PolicyDraft {
    PolicyDraft {
        policy_type: PolicyKind::Evidence,
        subject: "role:analyst".into(),
        action: action.into(),
        resource: "evidence:*".into(),
        effect,
        conditions: Map::new(),
        priority: 200,
        obligations: Vec::new(),
        approval_requirement: None,
        valid_from: None,
        expires_at: None,
        reason: None,
    }
}

fn activate(auth: &AuthorizationServices, draft: PolicyDraft) -> Policy {
    let id = auth
        .create_policy(&"admin-a".into(), draft, AT)
        .unwrap()
        .id
        .to_string();
    auth.review_policy(&"admin-b".into(), &id, AT).unwrap();
    approved(auth, |caller| auth.activate_policy(caller, &id, AT))
}

fn logged(auth: &AuthorizationServices, subject: &str) -> Vec<DecisionLogRecord> {
    let query = DecisionQuery {
        subject_id: Some(subject.into()),
        action: None,
        resource_id: None,
        limit: 100,
    };
    auth.query_decisions(&"admin-a".into(), &query, AT).unwrap()
}

// ----- bootstrap and subjects -----

#[test]
fn bootstrap_needs_two_people_and_happens_once() {
    let auth = AuthorizationServices::in_memory().unwrap();
    for ids in [&["a"][..], &["a", " a "], &["a", ""], &[]] {
        assert!(auth.bootstrap(&strings(ids)).is_err(), "{ids:?}");
    }
    let read = Action::EvidenceRead;
    assert_eq!(
        reason(&auth, "a", read, evidence("e", "A")),
        ReasonCode::UnknownSubject
    );
    auth.bootstrap(&strings(&["admin-a", "admin-b"])).unwrap();
    assert!(auth.bootstrap(&strings(&["evil-a", "evil-b"])).is_err());
    assert!(auth.subject("evil-a").is_err());
}

#[test]
fn administrators_cannot_reach_evidence_or_grant_themselves_access() {
    let auth = services();
    let read = Action::EvidenceRead;
    assert_eq!(
        reason(&auth, "admin-a", read, evidence("e", "A")),
        ReasonCode::HorizontalEscalation
    );
    let grant = auth.grant(
        &"admin-a".into(),
        "admin-a",
        &strings(&["analyst"]),
        &strings(&["A"]),
        AT,
    );
    assert!(
        matches!(grant, Err(AuthError::Unauthorized(_))),
        "{grant:?}"
    );
}

#[test]
fn an_access_approval_covers_only_the_roles_and_cases_it_named() {
    let auth = services();
    let admin = Caller::from("admin-a");
    let id = needs_approval(auth.grant(&admin, "analyst", &[], &strings(&["B"]), AT));
    auth.approve(&"admin-b".into(), &id, "ok", AT).unwrap();
    let approved = Caller::with_approval("admin-a", id);
    assert!(auth
        .grant(&approved, "analyst", &[], &strings(&["C"]), AT)
        .is_err());
    assert!(auth
        .grant(&approved, "outsider", &[], &strings(&["B"]), AT)
        .is_err());
    auth.grant(&approved, "analyst", &[], &strings(&["B"]), AT)
        .unwrap();
    attempt(&auth, "analyst", Action::EvidenceRead, evidence("e", "B")).unwrap();
}

#[test]
fn revoked_and_disabled_subjects_lose_access_at_once() {
    let auth = services();
    let read = Action::EvidenceRead;
    attempt(&auth, "analyst", read, evidence("e", "A")).unwrap();
    approved(&auth, |caller| {
        auth.revoke(caller, "analyst", &[], &strings(&["A"]), AT)
    });
    assert!(attempt(&auth, "analyst", read, evidence("e", "A")).is_err());

    attempt(&auth, "outsider", read, evidence("e", "B")).unwrap();
    approved(&auth, |caller| auth.disable_subject(caller, "outsider", AT));
    assert!(attempt(&auth, "outsider", read, evidence("e", "B")).is_err());
}

// ----- scope and high-impact actions -----

#[test]
fn members_of_one_case_cannot_act_in_another() {
    let auth = services();
    for action in [
        Action::EvidenceIngest,
        Action::EvidenceRead,
        Action::EvidenceInspect,
        Action::EvidenceVerify,
        Action::EvidenceAnnotate,
    ] {
        attempt(&auth, "analyst", action, evidence("e", "A")).unwrap();
        assert_eq!(
            reason(&auth, "outsider", action, evidence("e", "A")),
            ReasonCode::HorizontalEscalation,
            "{action:?}"
        );
    }
}

#[test]
fn a_plain_allow_does_not_waive_approval_of_a_high_impact_action() {
    let auth = services();
    activate(&auth, draft("evidence.delete", PolicyEffect::Allow));
    let delete = Action::EvidenceDelete;
    let id = needs_approval(attempt(&auth, "analyst", delete, evidence("e1", "A")));
    auth.approve(&"reviewer".into(), &id, "ok", AT).unwrap();
    let analyst = Caller::with_approval("analyst", id);
    // Another resource, then the approved one, then a second use.
    assert_eq!(
        reason(&auth, analyst.clone(), delete, evidence("e2", "A")),
        ReasonCode::ApprovalMismatch
    );
    attempt(&auth, analyst.clone(), delete, evidence("e1", "A")).unwrap();
    assert!(attempt(&auth, analyst, delete, evidence("e1", "A")).is_err());
}

#[test]
fn ai_agents_cannot_administer_or_approve_whatever_their_roles() {
    let auth = services();
    let roles = ["administrator", "reviewer", "custodian"];
    enroll(&auth, "agent", SubjectType::AiAgent, &roles, "A");
    let export = Action::EvidenceExport;
    let id = needs_approval(attempt(&auth, "custodian", export, evidence("e", "A")));
    let agent = Caller::from("agent");
    assert!(auth.approve(&agent, &id, "ok", AT).is_err());
    assert!(auth.reject(&agent, &id, "no", AT).is_err());
    assert!(auth
        .grant(&agent, "analyst", &strings(&["administrator"]), &[], AT)
        .is_err());
    let policy = activate(&auth, draft("evidence.read", PolicyEffect::Allow));
    assert!(auth
        .suspend_policy(&agent, &policy.id.to_string(), AT)
        .is_err());
    assert!(auth.export_decision_log(&agent, AT).is_err());
    // The request is still open for a human.
    auth.approve(&"reviewer".into(), &id, "ok", AT).unwrap();
}

// ----- approvals -----

#[test]
fn approvals_are_decided_by_a_reviewer_of_the_case_other_than_the_requester() {
    let auth = services();
    enroll(
        &auth,
        "both",
        SubjectType::HumanUser,
        &["custodian", "reviewer"],
        "A",
    );
    let export = Action::EvidenceExport;
    let id = needs_approval(attempt(&auth, "both", export, evidence("e", "A")));
    for caller in ["analyst", "outsider", "stranger"] {
        assert!(auth.approve(&caller.into(), &id, "ok", AT).is_err());
        assert!(auth.reject(&caller.into(), &id, "no", AT).is_err());
    }
    assert!(auth.cancel(&"reviewer".into(), &id, AT).is_err());
    auth.cancel(&"both".into(), &id, AT).unwrap();
    assert!(auth.approve(&"reviewer".into(), &id, "late", AT).is_err());

    // Approving one's own request fails, is logged, and closes the request.
    let id = needs_approval(attempt(&auth, "both", export, evidence("e", "A")));
    assert!(auth.approve(&"both".into(), &id, "ok", AT).is_err());
    let own = logged(&auth, "both");
    assert!(own.iter().any(|r| r.reason_code == "self_approval"));
    assert!(auth.approve(&"reviewer".into(), &id, "ok", AT).is_err());
}

#[test]
fn a_rejected_request_stays_refused() {
    let auth = services();
    let export = Action::EvidenceExport;
    let id = needs_approval(attempt(&auth, "custodian", export, evidence("e", "A")));
    auth.reject(&"reviewer".into(), &id, "no", AT).unwrap();
    assert!(auth.approve(&"reviewer".into(), &id, "ok", AT).is_err());
    let caller = Caller::with_approval("custodian", id);
    assert!(attempt(&auth, caller, export, evidence("e", "A")).is_err());
}

#[test]
fn an_approval_is_void_once_the_resource_changes() {
    let auth = services();
    let export = Action::EvidenceExport;
    let id = needs_approval(attempt(&auth, "custodian", export, evidence("e", "A")));
    auth.approve(&"reviewer".into(), &id, "ok", AT).unwrap();
    let mut changed = evidence("e", "A");
    changed.updated_at = chrono::Utc::now();
    let caller = Caller::with_approval("custodian", id);
    assert!(attempt(&auth, caller, export, changed).is_err());
}

// ----- logging -----

#[test]
fn every_refusal_is_logged_including_unknown_input() {
    let auth = services();
    let known = json!(evidence("e", "A"));
    let cases = [
        ("evidence.teleport", known, ReasonCode::UnknownAction),
        (
            "evidence.read",
            json!({"resource_id": "x"}),
            ReasonCode::UnknownResource,
        ),
    ];
    for (action, resource, expected) in cases {
        let decision = auth.decide_untyped(&"probe".into(), action, &resource, "test", AT);
        assert_eq!(decision.effect, DecisionEffect::Deny);
        assert_eq!(decision.reason_code, expected);
    }
    assert!(attempt(&auth, "probe", Action::EvidenceRead, evidence("e", "A")).is_err());
    assert!(auth
        .approve(&"probe".into(), "no-such-approval", "ok", AT)
        .is_err());

    let actions: Vec<String> = logged(&auth, "probe")
        .into_iter()
        .map(|record| record.action)
        .collect();
    for action in ["evidence.teleport", "evidence.read", "approval.decide"] {
        assert!(actions.iter().any(|a| a == action), "{action}: {actions:?}");
    }
    assert_eq!(actions.len(), 4);
    let report = auth.verify_decision_log(&"admin-a".into(), AT).unwrap();
    assert!(report.valid, "{}", report.message);
}

#[test]
fn the_decision_log_is_readable_only_by_administrators() {
    let auth = services();
    for caller in ["analyst", "reviewer", "stranger"] {
        let caller = Caller::from(caller);
        assert!(auth.verify_decision_log(&caller, AT).is_err());
        assert!(auth.export_decision_log(&caller, AT).is_err());
        assert!(auth.archive_decision_log(&caller, "x", AT).is_err());
    }
    approved(&auth, |caller| auth.export_decision_log(caller, AT));
}

// ----- policy lifecycle -----

#[test]
fn a_policy_takes_effect_only_after_review_and_approval() {
    let auth = services();
    let (admin_a, admin_b) = (Caller::from("admin-a"), Caller::from("admin-b"));
    let read = || attempt(&auth, "analyst", Action::EvidenceRead, evidence("e", "A"));
    let deny = draft("evidence.read", PolicyEffect::Deny);

    assert!(auth
        .create_policy(&"analyst".into(), deny.clone(), AT)
        .is_err());
    let id = auth
        .create_policy(&admin_a, deny.clone(), AT)
        .unwrap()
        .id
        .to_string();
    read().unwrap();

    // Approved but unreviewed.
    let approval = needs_approval(auth.activate_policy(&admin_a, &id, AT));
    auth.approve(&admin_b, &approval, "ok", AT).unwrap();
    let approved_caller = Caller::with_approval("admin-a", approval);
    assert!(auth.activate_policy(&approved_caller, &id, AT).is_err());

    // The author cannot review, and a revision needs a new review.
    assert!(auth.review_policy(&admin_a, &id, AT).is_err());
    auth.review_policy(&admin_b, &id, AT).unwrap();
    auth.revise_policy(&admin_a, &id, deny, AT).unwrap();
    let approval = needs_approval(auth.activate_policy(&admin_a, &id, AT));
    auth.approve(&admin_b, &approval, "ok", AT).unwrap();
    let approved_caller = Caller::with_approval("admin-a", approval);
    assert!(auth.activate_policy(&approved_caller, &id, AT).is_err());
    read().unwrap();

    auth.review_policy(&admin_b, &id, AT).unwrap();
    approved(&auth, |caller| auth.activate_policy(caller, &id, AT));
    assert_eq!(
        reason(&auth, "analyst", Action::EvidenceRead, evidence("e", "A")),
        ReasonCode::ExplicitDeny
    );
    approved(&auth, |caller| auth.suspend_policy(caller, &id, AT));
    read().unwrap();
}

#[test]
fn rollback_restores_only_a_version_that_was_in_force() {
    let auth = services();
    let admin = Caller::from("admin-a");
    // Version 1 is a draft nobody reviewed; version 2 goes into force.
    let id = auth
        .create_policy(&admin, draft("evidence.*", PolicyEffect::Allow), AT)
        .unwrap()
        .id
        .to_string();
    let reviewed = auth
        .revise_policy(&admin, &id, draft("evidence.read", PolicyEffect::Allow), AT)
        .unwrap();
    auth.review_policy(&"admin-b".into(), &id, AT).unwrap();
    approved(&auth, |caller| auth.activate_policy(caller, &id, AT));

    for version in ["1", "99"] {
        let approval = needs_approval(auth.rollback_policy_version(&admin, &id, version, AT));
        auth.approve(&"admin-b".into(), &approval, "ok", AT)
            .unwrap();
        let caller = Caller::with_approval("admin-a", approval);
        assert!(
            auth.rollback_policy_version(&caller, &id, version, AT)
                .is_err(),
            "{version}"
        );
    }
    let restored = approved(&auth, |caller| {
        auth.rollback_policy_version(caller, &id, &reviewed.version, AT)
    });
    assert_eq!(restored.action, "evidence.read");
    assert_ne!(restored.version, reviewed.version);
    let versions: Vec<String> = auth
        .policy_history(&admin, &id, AT)
        .unwrap()
        .into_iter()
        .map(|policy| policy.version)
        .collect();
    assert!(versions.contains(&"1".to_string()), "{versions:?}");
}

#[test]
fn a_policy_draft_cannot_set_its_own_identity_or_lifecycle() {
    let mut content = json!(draft("evidence.read", PolicyEffect::Allow));
    assert!(serde_json::from_value::<PolicyDraft>(content.clone()).is_ok());
    content["lifecycle_state"] = json!("active");
    assert!(serde_json::from_value::<PolicyDraft>(content).is_err());
}

#[test]
fn an_evaluation_over_its_time_limit_is_denied() {
    let auth = services();
    let subject = auth.subject("analyst").unwrap();
    let policies = hideeyesaw_policy::InMemoryPolicyStore::new();
    let mut policy = draft("evidence.read", PolicyEffect::Allow).into_policy("admin-a");
    policy.lifecycle_state = PolicyLifecycle::Active;
    hideeyesaw_policy::PolicyStore::create(&policies, policy).unwrap();
    let approvals = hideeyesaw_policy::ApprovalStore::new();
    let log = DecisionLog::in_memory();
    let mut evaluator = AuthorizationEvaluator::new(&policies, &approvals, &log, AT);
    let request = |nonce: &str| -> AuthorizationRequest {
        serde_json::from_value(json!({
            "schema_version": "1.0.0",
            "request_id": nonce,
            "subject": subject,
            "action": "evidence.read",
            "resource": evidence("e", "A"),
            "environment": hideeyesaw_policy::EnvironmentContext::default(),
            "purpose": "test",
            "requested_at": chrono::Utc::now(),
            "request_nonce": nonce,
            "correlation_id": nonce,
            "requested_scope": [],
            "bypass_attempt": false,
        }))
        .unwrap()
    };
    let allowed = evaluator.evaluate(&request("n1"));
    assert_eq!(allowed.effect, DecisionEffect::Allow, "{allowed:?}");
    evaluator.time_limit = Duration::ZERO;
    let decision = evaluator.evaluate(&request("n2"));
    assert_ne!(decision.effect, DecisionEffect::Allow);
    assert_eq!(decision.reason_code, ReasonCode::EvaluationError);
    assert_eq!(log.len().unwrap(), 2);
}

// ----- persistence and concurrency -----

#[test]
fn separate_connections_share_state_and_consume_an_approval_once() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("authorization.db");
    let auth = AuthorizationServices::open(&path).unwrap();
    staffed(&auth);
    let export = Action::EvidenceExport;
    let id = needs_approval(attempt(&auth, "custodian", export, evidence("e", "A")));
    auth.approve(&"reviewer".into(), &id, "ok", AT).unwrap();
    drop(auth);

    let barrier = Arc::new(Barrier::new(6));
    let handles: Vec<_> = (0..6)
        .map(|_| {
            let auth = AuthorizationServices::open(&path).unwrap();
            let (barrier, id) = (Arc::clone(&barrier), id.clone());
            thread::spawn(move || {
                let caller = Caller::with_approval("custodian", id);
                barrier.wait();
                attempt(&auth, caller, export, evidence("e", "A")).is_ok()
            })
        })
        .collect();
    let allowed = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .filter(|ok| *ok)
        .count();
    assert_eq!(allowed, 1);

    let auth = AuthorizationServices::open(&path).unwrap();
    let report = auth.verify_decision_log(&"admin-a".into(), AT).unwrap();
    assert!(report.valid, "{}", report.message);
}

#[test]
fn an_edited_log_is_detected_on_the_next_open() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("authorization.db");
    let auth = AuthorizationServices::open(&path).unwrap();
    staffed(&auth);
    drop(auth);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let triggers: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let delete = "DELETE FROM decision_log WHERE seq = 3";
    assert!(conn.execute(delete, []).is_err(), "triggers: {triggers:?}");
    for trigger in triggers {
        conn.execute(&format!("DROP TRIGGER {trigger}"), [])
            .unwrap();
    }
    assert_eq!(conn.execute(delete, []).unwrap(), 1);
    drop(conn);
    assert!(AuthorizationServices::open(&path).is_err());
}

// ----- CLI -----

fn cli(database: &Path, command: &Value) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hideeyesaw-policy"))
        .arg(database)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(command.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["ok"].as_bool(), Some(output.status.success()));
    result
}

#[test]
fn the_cli_carries_an_approval_across_separate_runs() {
    let dir = tempdir().unwrap();
    let db = dir.path().join("authorization.db");
    let register = json!({
        "command": "register_subject", "actor_id": "admin-a",
        "subject_id": "analyst", "subject_type": "human_user",
    });
    assert_eq!(cli(&db, &register)["ok"], false);
    let bootstrap = json!({"command": "bootstrap", "administrators": ["admin-a", "admin-b"]});
    assert_eq!(cli(&db, &bootstrap)["ok"], true);
    assert_eq!(cli(&db, &bootstrap)["ok"], false);
    assert_eq!(cli(&db, &register)["ok"], true);

    let mut grant = json!({
        "command": "grant_scope", "actor_id": "admin-a", "subject_id": "analyst",
        "roles": ["analyst"], "cases": ["A"],
    });
    let ask = |grant: &Value| {
        let refused = cli(&db, grant);
        assert_eq!(refused["error"]["code"], "policy.approval_required");
        refused["error"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let approve = |actor: &str, id: &str| {
        let command =
            json!({"command": "approve", "actor_id": actor, "decide_id": id, "reason": "ok"});
        cli(&db, &command)
    };
    assert_eq!(approve("admin-a", &ask(&grant))["ok"], false);
    let id = ask(&grant);
    assert_eq!(approve("admin-b", &id)["ok"], true);
    grant["approval_id"] = json!(id);
    assert_eq!(cli(&db, &grant)["ok"], true);
    assert_eq!(cli(&db, &grant)["ok"], false);

    let mut evaluate = json!({
        "command": "evaluate_policy", "actor_id": "analyst", "action": "evidence.read",
        "resource": evidence("e", "A"), "purpose": "triage",
    });
    assert_eq!(cli(&db, &evaluate)["result"]["effect"], "allow");
    evaluate["resource"] = json!(evidence("e", "B"));
    assert_eq!(cli(&db, &evaluate)["result"]["effect"], "deny");
}
