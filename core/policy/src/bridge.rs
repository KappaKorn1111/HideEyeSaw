//! Server-side authorization bridges for vault and intake enforcement points.

use chrono::Utc;
use hideeyesaw_domain::{
    EntityId, Labels, Metadata, Policy, PolicyEffect, PolicyKind, PolicyLifecycle, SchemaVersion,
};
use serde_json::{json, Map};

use crate::action::Action;
use crate::admin::activate_policy;
use crate::approval::ApprovalStore;
use crate::decision::DecisionEffect;
use crate::decision_log::{DecisionLog, EnforcementPoint};
use crate::error::AuthError;
use crate::evaluator::AuthorizationEvaluator;
use crate::request::{AuthorizationRequest, EnvironmentContext};
use crate::resource::{ResourceAttributes, ResourceType};
use crate::store::{InMemoryPolicyStore, PolicyStore};
use crate::subject::{AuthenticationContext, IdentityStatus, Subject, SubjectType};

/// Shared authorization services for a process (vault/intake/CLI).
pub struct AuthorizationServices {
    /// Policy store.
    pub policies: InMemoryPolicyStore,
    /// Approvals.
    pub approvals: ApprovalStore,
    /// Decision log.
    pub decision_log: DecisionLog,
}

impl AuthorizationServices {
    /// Create empty services.
    #[must_use]
    pub fn new() -> Self {
        Self {
            policies: InMemoryPolicyStore::new(),
            approvals: ApprovalStore::new(),
            decision_log: DecisionLog::in_memory(),
        }
    }

    /// Install a baseline allow policy for lab/service ingest (active).
    ///
    /// # Errors
    /// Returns administration / store errors.
    pub fn install_default_ingest_allow(&self, created_by: &str) -> Result<Policy, AuthError> {
        let now = Utc::now();
        let policy = Policy {
            id: EntityId::new_v7(),
            entity_type: "policy".into(),
            schema_version: SchemaVersion::v1(),
            created_at: now,
            updated_at: now,
            lifecycle_state: PolicyLifecycle::Draft,
            labels: Labels::default(),
            metadata: Metadata::empty(),
            policy_type: PolicyKind::Evidence,
            subject: "service_identity:*".into(),
            action: "evidence.ingest".into(),
            resource: "evidence:*".into(),
            effect: PolicyEffect::Allow,
            conditions: Map::new(),
            priority: 100,
            version: "1".into(),
            created_by: created_by.into(),
            obligations: Vec::new(),
            approval_requirement: None,
            valid_from: None,
            expires_at: None,
            reason: Some("default lab ingest allow for service identities".into()),
        };
        self.policies.put(policy.clone())?;
        activate_policy(
            &self.policies,
            &policy.id.to_string(),
            created_by,
            SubjectType::HumanUser,
        )
    }

    /// Allow human operators to ingest evidence (least-privilege family: ingest only).
    ///
    /// # Errors
    /// Returns administration / store errors.
    pub fn install_human_ingest_allow(&self, created_by: &str) -> Result<Policy, AuthError> {
        let now = Utc::now();
        let policy = Policy {
            id: EntityId::new_v7(),
            entity_type: "policy".into(),
            schema_version: SchemaVersion::v1(),
            created_at: now,
            updated_at: now,
            lifecycle_state: PolicyLifecycle::Draft,
            labels: Labels::default(),
            metadata: Metadata::empty(),
            policy_type: PolicyKind::Evidence,
            subject: "human_user:*".into(),
            action: "evidence.ingest".into(),
            resource: "evidence:*".into(),
            effect: PolicyEffect::Allow,
            conditions: Map::new(),
            priority: 90,
            version: "1".into(),
            created_by: created_by.into(),
            obligations: Vec::new(),
            approval_requirement: None,
            valid_from: None,
            expires_at: None,
            reason: Some("human operator evidence ingest".into()),
        };
        self.policies.put(policy.clone())?;
        activate_policy(
            &self.policies,
            &policy.id.to_string(),
            created_by,
            SubjectType::HumanUser,
        )
    }

    /// Install baseline ingest allows used by local vault/intake processes.
    ///
    /// # Errors
    /// Returns administration / store errors.
    pub fn install_baseline_lab_policies(&self, created_by: &str) -> Result<(), AuthError> {
        self.install_default_ingest_allow(created_by)?;
        self.install_human_ingest_allow(created_by)?;
        Ok(())
    }
}

impl Default for AuthorizationServices {
    fn default() -> Self {
        Self::new()
    }
}

/// Map a coarse actor type string into [`SubjectType`].
#[must_use]
pub fn subject_type_from_actor(actor_type: &str) -> SubjectType {
    match actor_type {
        "human" | "human_user" | "operator" => SubjectType::HumanUser,
        "ai" | "ai_agent" => SubjectType::AiAgent,
        "scheduled_job" => SubjectType::ScheduledJob,
        "background_worker" => SubjectType::BackgroundWorker,
        "system" | "system_process" => SubjectType::SystemProcess,
        _ => SubjectType::ServiceIdentity,
    }
}

/// Authorize evidence ingest at a given enforcement point.
///
/// # Errors
/// Returns [`AuthError::Unauthorized`] on deny / pending / error.
pub fn authorize_evidence_ingest(
    services: &AuthorizationServices,
    actor_id: &str,
    actor_type: &str,
    authorization_scope: &str,
    case_id: Option<&str>,
    purpose: &str,
    enforcement_point: EnforcementPoint,
) -> Result<(), AuthError> {
    let now = Utc::now();
    let st = subject_type_from_actor(actor_type);
    let mut attributes = Map::new();
    if let Some(case) = case_id {
        attributes.insert("case_membership".into(), json!([case]));
    }
    let scope_parts: Vec<String> = authorization_scope
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let subject = Subject {
        subject_id: actor_id.to_string(),
        subject_type: st,
        identity_status: IdentityStatus::Active,
        attributes,
        authentication_context: AuthenticationContext {
            authentication_strength: "mtls".into(),
            session_id: None,
            authenticated_at: now,
            method: "server".into(),
        },
        authorization_scope: scope_parts.clone(),
        effective_permissions: vec![],
        created_at: now,
        updated_at: now,
    };
    let resource_id = format!("ingest-{}", EntityId::new_v7());
    let resource = ResourceAttributes {
        resource_id,
        resource_type: ResourceType::Evidence,
        owner_reference: Some(actor_id.to_string()),
        classification: None,
        lifecycle_state: "imported".into(),
        case_reference: case_id.map(str::to_string),
        device_reference: None,
        provenance_status: Some("pending".into()),
        integrity_status: Some("pending".into()),
        quarantine_status: None,
        sensitivity: None,
        created_by: Some(actor_id.to_string()),
        created_at: now,
        updated_at: now,
        attributes: Map::new(),
    };
    let request = AuthorizationRequest {
        request_id: EntityId::new_v7().to_string(),
        subject,
        action: Action::EvidenceIngest,
        resource,
        environment: EnvironmentContext {
            current_time: now,
            authentication_strength: Some("mtls".into()),
            max_request_age_seconds: 300,
            ..EnvironmentContext::default()
        },
        purpose: purpose.to_string(),
        requested_at: now,
        request_nonce: EntityId::new_v7().to_string(),
        client_reference: None,
        correlation_id: EntityId::new_v7().to_string(),
        requested_scope: scope_parts,
        bypass_attempt: false,
    };
    let evaluator = AuthorizationEvaluator::new(
        &services.policies,
        &services.approvals,
        &services.decision_log,
        enforcement_point,
    );
    let decision = evaluator.evaluate(&request);
    if decision.effect != DecisionEffect::Allow {
        return Err(AuthError::Unauthorized(format!(
            "{} ({})",
            decision.reason_code.as_str(),
            decision.decision_id
        )));
    }
    Ok(())
}
