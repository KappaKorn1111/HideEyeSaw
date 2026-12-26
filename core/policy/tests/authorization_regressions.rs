//! Security regressions for the HideEyeSaw authorization evaluator.
//!
//! Subjects and policies here carry only attributes a real caller would have;
//! no attribute exists to switch a guard on.

use chrono::Utc;
use hideeyesaw_domain::{
    EntityId, Labels, Metadata, Policy, PolicyEffect, PolicyKind, PolicyLifecycle, SchemaVersion,
};
use hideeyesaw_policy::{
    run_command, Action, ApprovalStore, AuthenticationContext, AuthorizationDecision,
    AuthorizationEvaluator, AuthorizationRequest, DecisionEffect, DecisionLog, EnforcementPoint,
    EnvironmentContext, IdentityStatus, InMemoryPolicyStore, PolicyCommand, PolicyRuntime,
    PolicyStore, ReasonCode, ResourceAttributes, ResourceType, Subject, SubjectType,
};
use serde_json::{json, Map};
use std::sync::{Arc, Barrier};
use std::thread;

fn active_policy(action: &str, effect: PolicyEffect) -> Policy {
    let now = Utc::now();
    Policy {
        id: EntityId::new_v7(),
        entity_type: "policy".into(),
        schema_version: SchemaVersion::v1(),
        created_at: now,
        updated_at: now,
        lifecycle_state: PolicyLifecycle::Active,
        labels: Labels::default(),
        metadata: Metadata::empty(),
        policy_type: PolicyKind::Evidence,
        subject: "human_user:*".into(),
        action: action.into(),
        resource: "evidence:*".into(),
        effect,
        conditions: Map::new(),
        priority: 10,
        version: "1".into(),
        created_by: "test-admin".into(),
        obligations: Vec::new(),
        approval_requirement: None,
        valid_from: None,
        expires_at: None,
        reason: None,
    }
}

fn request(subject_id: &str, case: &str, action: Action) -> AuthorizationRequest {
    let now = Utc::now();
    let mut attributes = Map::new();
    attributes.insert("case_membership".into(), json!([case]));
    AuthorizationRequest {
        request_id: EntityId::new_v7().to_string(),
        subject: Subject {
            subject_id: subject_id.into(),
            subject_type: SubjectType::HumanUser,
            identity_status: IdentityStatus::Active,
            attributes,
            authentication_context: AuthenticationContext {
                authentication_strength: "mfa".into(),
                session_id: None,
                authenticated_at: now,
                method: "test".into(),
            },
            authorization_scope: vec![format!("case:{case}")],
            effective_permissions: vec![],
            created_at: now,
            updated_at: now,
        },
        action,
        resource: ResourceAttributes {
            resource_id: "e1".into(),
            resource_type: ResourceType::Evidence,
            owner_reference: Some("owner-1".into()),
            classification: None,
            lifecycle_state: "validated".into(),
            case_reference: Some("case-1".into()),
            device_reference: None,
            provenance_status: Some("present".into()),
            integrity_status: Some("valid".into()),
            quarantine_status: None,
            sensitivity: None,
            created_by: Some("owner-1".into()),
            created_at: now,
            updated_at: now,
            attributes: Map::new(),
        },
        environment: EnvironmentContext::default(),
        purpose: "case review".into(),
        requested_at: now,
        request_nonce: EntityId::new_v7().to_string(),
        client_reference: None,
        correlation_id: EntityId::new_v7().to_string(),
        requested_scope: vec![format!("case:{case}")],
        bypass_attempt: false,
    }
}

struct Engine {
    policies: InMemoryPolicyStore,
    approvals: ApprovalStore,
    log: DecisionLog,
}

impl Engine {
    fn with(policy: Policy) -> Self {
        let policies = InMemoryPolicyStore::new();
        policies.put(policy).unwrap();
        Self {
            policies,
            approvals: ApprovalStore::new(),
            log: DecisionLog::in_memory(),
        }
    }

    fn evaluator(&self) -> AuthorizationEvaluator<'_> {
        AuthorizationEvaluator::new(
            &self.policies,
            &self.approvals,
            &self.log,
            EnforcementPoint::Api,
        )
    }

    fn eval(&self, request: &AuthorizationRequest) -> AuthorizationDecision {
        self.evaluator().evaluate(request)
    }
}

#[test]
fn outsider_cannot_reach_another_owners_case_through_a_broad_allow() {
    for action in [
        Action::EvidenceRead,
        Action::EvidenceAnnotate,
        Action::EvidenceExport,
    ] {
        let engine = Engine::with(active_policy("evidence.*", PolicyEffect::Allow));
        let decision = engine.eval(&request("outsider", "case-2", action));
        assert_eq!(decision.effect, DecisionEffect::Deny, "{action:?}");
        assert_eq!(decision.reason_code, ReasonCode::HorizontalEscalation);
    }
}

#[test]
fn quarantined_evidence_needs_a_policy_that_explicitly_permits_it() {
    let mut req = request("analyst", "case-1", Action::EvidenceRead);
    req.resource.quarantine_status = Some("quarantined".into());

    let engine = Engine::with(active_policy("evidence.read", PolicyEffect::Allow));
    let decision = engine.eval(&req);
    assert_eq!(decision.effect, DecisionEffect::Deny);
    assert_eq!(decision.reason_code, ReasonCode::ResourceQuarantined);

    let mut permitting = active_policy("evidence.read", PolicyEffect::Allow);
    permitting
        .conditions
        .insert("quarantine_access".into(), json!(true));
    let engine = Engine::with(permitting);
    assert_eq!(engine.eval(&req).effect, DecisionEffect::Allow);
}

#[test]
fn allow_is_withheld_when_the_decision_cannot_be_logged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("decisions.db");
    let mut engine = Engine::with(active_policy("evidence.read", PolicyEffect::Allow));
    engine.log = DecisionLog::open_sqlite(&path).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE decision_log;")
        .unwrap();

    let decision = engine.eval(&request("analyst", "case-1", Action::EvidenceRead));
    assert_eq!(decision.effect, DecisionEffect::ErrorDenied);
}

#[test]
fn simulation_neither_creates_nor_consumes_approvals() {
    let engine = Engine::with(active_policy(
        "evidence.seal",
        PolicyEffect::RequireApproval,
    ));
    let mut req = request("analyst", "case-1", Action::EvidenceSeal);

    let simulated = engine.evaluator().simulate(&req);
    assert_eq!(simulated.effect, DecisionEffect::PendingApproval);
    assert_eq!(simulated.approval_id, None);

    let approval_id = engine.eval(&req).approval_id.unwrap();
    engine
        .approvals
        .approve(
            &approval_id,
            "approver",
            SubjectType::HumanUser,
            Utc::now(),
            "ok",
        )
        .unwrap();
    req.environment.approval_context = Some(approval_id);
    assert_eq!(
        engine.evaluator().simulate(&req).effect,
        DecisionEffect::Allow
    );
    assert_eq!(engine.eval(&req).effect, DecisionEffect::Allow);
}

#[test]
fn one_approval_authorizes_exactly_one_concurrent_request() {
    for _ in 0..50 {
        let engine = Arc::new(Engine::with(active_policy(
            "evidence.seal",
            PolicyEffect::RequireApproval,
        )));
        let mut req = request("analyst", "case-1", Action::EvidenceSeal);
        let approval_id = engine.eval(&req).approval_id.unwrap();
        engine
            .approvals
            .approve(
                &approval_id,
                "approver",
                SubjectType::HumanUser,
                Utc::now(),
                "ok",
            )
            .unwrap();
        req.environment.approval_context = Some(approval_id);

        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let (engine, req, barrier) =
                    (Arc::clone(&engine), req.clone(), Arc::clone(&barrier));
                thread::spawn(move || {
                    barrier.wait();
                    engine.eval(&req).effect
                })
            })
            .collect();
        let allowed = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|effect| *effect == DecisionEffect::Allow)
            .count();
        assert_eq!(allowed, 1);
    }
}

#[test]
fn a_fresh_request_cannot_be_replayed() {
    let engine = Engine::with(active_policy("evidence.read", PolicyEffect::Allow));
    let req = request("analyst", "case-1", Action::EvidenceRead);
    assert_eq!(engine.eval(&req).effect, DecisionEffect::Allow);

    let mut replay = req;
    replay.request_id = EntityId::new_v7().to_string();
    let decision = engine.eval(&replay);
    assert_eq!(decision.effect, DecisionEffect::Deny);
    assert_eq!(decision.reason_code, ReasonCode::ReplayDetected);
}

#[test]
fn put_policy_command_cannot_install_an_active_policy() {
    let runtime = PolicyRuntime::new();
    let policy = active_policy("evidence.*", PolicyEffect::Allow);
    let result = run_command(&runtime, PolicyCommand::PutPolicy { policy });
    assert!(!result.ok);
    assert!(runtime.policies.list_all().unwrap().is_empty());
}
