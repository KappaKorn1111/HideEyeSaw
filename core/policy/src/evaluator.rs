//! Central HideEyeSaw authorization evaluator (deny-by-default, fail closed).

use std::time::{Duration, Instant};

use chrono::Utc;
use hideeyesaw_domain::{Policy, PolicyEffect, PolicyLifecycle, SchemaVersion};
use serde_json::json;

use crate::action::Action;
use crate::ai_boundary::evaluate_ai_boundary;
use crate::approval::{approval_error_reason, ApprovalStore};
use crate::conditions::{collect_approval_requirement, collect_obligations, evaluate_conditions};
use crate::decision::{AuthorizationDecision, DecisionEffect, ReasonCode};
use crate::decision_log::{new_decision_id, DecisionLog, EnforcementPoint};
use crate::error::AuthError;
use crate::matcher::{match_action_selector, match_resource_selector, match_subject_selector};
use crate::request::{AuthorizationRequest, MAX_REQUEST_AGE_SECONDS};
use crate::resource::ResourceType;
use crate::store::PolicyStore;
use crate::subject::SubjectType;

/// Central policy evaluator.
pub struct AuthorizationEvaluator<'a> {
    /// Policy store.
    pub policies: &'a dyn PolicyStore,
    /// Approval store.
    pub approvals: &'a ApprovalStore,
    /// Decision log.
    pub decision_log: &'a DecisionLog,
    /// Enforcement point for logging.
    pub enforcement_point: EnforcementPoint,
    /// An evaluation that takes longer than this is denied.
    pub time_limit: Duration,
}

impl<'a> AuthorizationEvaluator<'a> {
    /// Build an evaluator bound to stores and an enforcement point.
    #[must_use]
    pub const fn new(
        policies: &'a dyn PolicyStore,
        approvals: &'a ApprovalStore,
        decision_log: &'a DecisionLog,
        enforcement_point: EnforcementPoint,
    ) -> Self {
        Self {
            policies,
            approvals,
            decision_log,
            enforcement_point,
            time_limit: Duration::from_secs(5),
        }
    }

    /// Evaluate an authorization request.
    ///
    /// An allow is returned only after the nonce is claimed, any approval is
    /// consumed, and the decision is durably logged. Time comes from this host,
    /// so a caller cannot make a stale request or expired approval look current.
    #[must_use]
    pub fn evaluate(&self, request: &AuthorizationRequest) -> AuthorizationDecision {
        let mut request = request.clone();
        request.environment.current_time = Utc::now();
        request.environment.max_request_age_seconds = request
            .environment
            .max_request_age_seconds
            .min(MAX_REQUEST_AGE_SECONDS);
        let request = &request;
        let started = Instant::now();
        let decision_id = new_decision_id();
        let duration = || started.elapsed().as_micros() as u64;

        let decision = self
            .evaluate_inner(request, &decision_id, duration, true)
            .and_then(|planned| {
                if started.elapsed() > self.time_limit {
                    return Err(AuthError::EvaluationFailed("evaluation timed out".into()));
                }
                self.commit_allow(request, planned)
            })
            .unwrap_or_else(|err| self.map_error(request, &decision_id, err, duration()));

        match self
            .decision_log
            .record_decision(&decision, request, self.enforcement_point)
        {
            Ok(_) => decision,
            Err(_) => AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::EvaluationError,
                summary(request, "decision could not be logged"),
                duration(),
            ),
        }
    }

    /// Simulate evaluation without logging or touching approvals or nonces.
    #[must_use]
    pub fn simulate(&self, request: &AuthorizationRequest) -> AuthorizationDecision {
        let started = Instant::now();
        let decision_id = new_decision_id();
        let duration = || started.elapsed().as_micros() as u64;
        let mut decision = self
            .evaluate_inner(request, &decision_id, duration, false)
            .unwrap_or_else(|err| self.map_error(request, &decision_id, err, duration()));
        decision.redacted_context_summary =
            format!("simulation: {}", decision.redacted_context_summary);
        decision
    }

    fn commit_allow(
        &self,
        request: &AuthorizationRequest,
        decision: AuthorizationDecision,
    ) -> Result<AuthorizationDecision, AuthError> {
        if decision.effect != DecisionEffect::Allow {
            return Ok(decision);
        }
        if !self
            .decision_log
            .claim_nonce(&request.subject.subject_id, &request.request_nonce)?
        {
            return Ok(AuthorizationDecision::denied(
                decision.decision_id,
                &request.request_id,
                ReasonCode::ReplayDetected,
                summary(request, "request nonce already used"),
                decision.evaluation_duration_us,
            ));
        }
        if let Some(approval_id) = &decision.approval_id {
            if let Err(err) = self.approvals.consume_for_request(
                approval_id,
                request,
                request.environment.current_time,
            ) {
                return Ok(AuthorizationDecision::denied(
                    decision.decision_id,
                    &request.request_id,
                    approval_error_reason(&err),
                    summary(request, &err.to_string()),
                    decision.evaluation_duration_us,
                ));
            }
        }
        Ok(decision)
    }

    fn evaluate_inner(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        duration: impl Fn() -> u64,
        commit: bool,
    ) -> Result<AuthorizationDecision, AuthError> {
        // 1. Validate request
        request.validate()?;

        if request.action.family() != request.resource.resource_type.as_str() {
            return Err(AuthError::InvalidRequest(format!(
                "action {} does not apply to a {} resource",
                request.action.as_str(),
                request.resource.resource_type.as_str()
            )));
        }

        // Hard resource / integrity guards (before policy match).
        if let Some(d) = self.resource_guards(request, decision_id, duration()) {
            return Ok(d);
        }

        // AI Fortress boundary
        let ai = evaluate_ai_boundary(request);
        if ai.blocked {
            return Ok(AuthorizationDecision {
                schema_version: SchemaVersion::v1(),
                decision_id: decision_id.into(),
                request_id: request.request_id.clone(),
                effect: DecisionEffect::Deny,
                reason_code: ai.reason_code.unwrap_or(ReasonCode::AiSelfPermission),
                matched_policy_ids: Vec::new(),
                policy_versions: Vec::new(),
                obligations: Vec::new(),
                approval_required: false,
                approval_id: None,
                decision_timestamp: request.environment.current_time,
                evaluation_duration_us: duration(),
                redacted_context_summary: ai.message,
                failure_code: Some(ReasonCode::AiSelfPermission.as_str().into()),
                security_audit_event: ai.security_audit_event,
            });
        }

        // Scope / escalation guards
        if let Some(d) = self.escalation_guards(request, decision_id, duration()) {
            return Ok(d);
        }

        // 6–9. Load applicable policies, match, evaluate conditions, conflict resolution
        let applicable = self
            .policies
            .load_applicable(request.environment.current_time)?;
        let mut matched: Vec<Policy> = Vec::new();
        for policy in applicable {
            if !match_subject_selector(&policy.subject, &request.subject) {
                continue;
            }
            if !match_action_selector(&policy.action, request.action) {
                continue;
            }
            if !match_resource_selector(&policy.resource, &request.resource) {
                continue;
            }
            match evaluate_conditions(&policy, request) {
                Ok(true) => matched.push(policy),
                Ok(false) => {}
                Err(err) => return Err(err),
            }
        }

        if matched.is_empty() {
            return Ok(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::NoMatchingPolicy,
                summary(request, "default deny: no matching policy"),
                duration(),
            ));
        }

        // Conflict resolution: explicit deny overrides allow / require_approval.
        let mut denies: Vec<&Policy> = matched
            .iter()
            .filter(|p| p.effect == PolicyEffect::Deny)
            .collect();
        denies.sort_by(|a, b| b.priority.cmp(&a.priority));
        if let Some(deny) = denies.first() {
            return Ok(AuthorizationDecision {
                schema_version: SchemaVersion::v1(),
                decision_id: decision_id.into(),
                request_id: request.request_id.clone(),
                effect: DecisionEffect::Deny,
                reason_code: ReasonCode::ExplicitDeny,
                matched_policy_ids: vec![deny.id.to_string()],
                policy_versions: vec![deny.version.clone()],
                obligations: Vec::new(),
                approval_required: false,
                approval_id: None,
                decision_timestamp: request.environment.current_time,
                evaluation_duration_us: duration(),
                redacted_context_summary: summary(request, "explicit deny"),
                failure_code: Some(ReasonCode::ExplicitDeny.as_str().into()),
                security_audit_event: false,
            });
        }

        let mut grants: Vec<&Policy> = matched
            .iter()
            .filter(|p| p.effect != PolicyEffect::Deny)
            .collect();
        if request.resource.is_quarantined() {
            grants.retain(|p| p.conditions.get("quarantine_access") == Some(&json!(true)));
            if grants.is_empty() {
                return Ok(AuthorizationDecision::denied(
                    decision_id,
                    &request.request_id,
                    ReasonCode::ResourceQuarantined,
                    summary(request, "no policy explicitly permits quarantined access"),
                    duration(),
                ));
            }
        }
        grants.sort_by(|a, b| b.priority.cmp(&a.priority));

        // A matching approval requirement holds whatever its priority, so a
        // broader allow cannot be used to skip it.
        let needs_approval = |p: &Policy| {
            p.effect == PolicyEffect::RequireApproval || collect_approval_requirement(p).is_some()
        };
        let gated = grants.iter().copied().find(|p| needs_approval(p));
        let chosen = gated
            .or_else(|| grants.first().copied())
            .ok_or_else(|| AuthError::EvaluationFailed("no grant among matched policies".into()))?;

        let obligations = collect_obligations(chosen);
        let matched_ids: Vec<String> = grants.iter().map(|p| p.id.to_string()).collect();
        let versions: Vec<String> = grants.iter().map(|p| p.version.clone()).collect();

        if gated.is_some() || request.action.is_high_impact() {
            return self.pending_or_approved(
                request,
                decision_id,
                chosen,
                matched_ids,
                versions,
                obligations,
                duration(),
                commit,
            );
        }

        Ok(AuthorizationDecision {
            schema_version: SchemaVersion::v1(),
            decision_id: decision_id.into(),
            request_id: request.request_id.clone(),
            effect: DecisionEffect::Allow,
            reason_code: ReasonCode::Allowed,
            matched_policy_ids: matched_ids,
            policy_versions: versions,
            obligations,
            approval_required: false,
            approval_id: None,
            decision_timestamp: request.environment.current_time,
            evaluation_duration_us: duration(),
            redacted_context_summary: summary(request, "allow"),
            failure_code: None,
            security_audit_event: false,
        })
    }

    fn pending_or_approved(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        chosen: &Policy,
        matched_ids: Vec<String>,
        versions: Vec<String>,
        obligations: Vec<serde_json::Value>,
        duration_us: u64,
        commit: bool,
    ) -> Result<AuthorizationDecision, AuthError> {
        // Approval cannot override an explicit deny (already handled).
        let policy_version = format!("{}@{}", chosen.id, chosen.version);
        if let Some(approval_id) = &request.environment.approval_context {
            match self.approvals.validate_for_request(
                approval_id,
                request,
                request.environment.current_time,
            ) {
                Ok(record) if record.policy_version != policy_version => {
                    return Ok(AuthorizationDecision::denied(
                        decision_id,
                        &request.request_id,
                        ReasonCode::ApprovalMismatch,
                        summary(request, "the approving policy changed"),
                        duration_us,
                    ));
                }
                Ok(record) => {
                    return Ok(AuthorizationDecision {
                        schema_version: SchemaVersion::v1(),
                        decision_id: decision_id.into(),
                        request_id: request.request_id.clone(),
                        effect: DecisionEffect::Allow,
                        reason_code: ReasonCode::Allowed,
                        matched_policy_ids: matched_ids,
                        policy_versions: versions,
                        obligations,
                        approval_required: false,
                        approval_id: Some(record.approval_id),
                        decision_timestamp: request.environment.current_time,
                        evaluation_duration_us: duration_us,
                        redacted_context_summary: summary(request, "allow with approval"),
                        failure_code: None,
                        security_audit_event: false,
                    });
                }
                Err(err) => {
                    let reason = approval_error_reason(&err);
                    return Ok(AuthorizationDecision::denied(
                        decision_id,
                        &request.request_id,
                        reason,
                        summary(request, &err.to_string()),
                        duration_us,
                    ));
                }
            }
        }

        // Create pending approval.
        let req_obj = collect_approval_requirement(chosen).unwrap_or_else(|| json!({}));
        let ttl = req_obj
            .get("ttl_seconds")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(3600);
        let two_person = req_obj
            .get("two_person")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let reuse_allowed = req_obj
            .get("reuse_allowed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let approval_id = if commit {
            let record = self.approvals.request_approval(
                request,
                policy_version,
                ttl,
                two_person,
                reuse_allowed,
                format!("policy {} requires approval", chosen.id),
            )?;
            Some(record.approval_id)
        } else {
            None
        };

        Ok(AuthorizationDecision {
            schema_version: SchemaVersion::v1(),
            decision_id: decision_id.into(),
            request_id: request.request_id.clone(),
            effect: DecisionEffect::PendingApproval,
            reason_code: ReasonCode::PendingApproval,
            matched_policy_ids: matched_ids,
            policy_versions: versions,
            obligations,
            approval_required: true,
            approval_id,
            decision_timestamp: request.environment.current_time,
            evaluation_duration_us: duration_us,
            redacted_context_summary: summary(request, "pending approval"),
            failure_code: None,
            security_audit_event: false,
        })
    }

    fn resource_guards(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        duration_us: u64,
    ) -> Option<AuthorizationDecision> {
        if request.resource.resource_type == ResourceType::Device && request.resource.is_revoked() {
            return Some(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::DeviceRevoked,
                summary(request, "device revoked"),
                duration_us,
            ));
        }
        if request.resource.resource_type == ResourceType::Update && request.resource.is_revoked() {
            return Some(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::UpdateRevoked,
                summary(request, "update revoked"),
                duration_us,
            ));
        }
        if request.resource.resource_type == ResourceType::Evidence
            && request.resource.integrity_invalid()
        {
            return Some(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::EvidenceIntegrityInvalid,
                summary(request, "evidence integrity invalid"),
                duration_us,
            ));
        }
        if request.resource.is_sealed()
            && matches!(
                request.action,
                Action::EvidenceAnnotate | Action::EvidenceDelete | Action::EvidenceSeal
            )
        {
            return Some(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::SealedEvidenceRestriction,
                summary(request, "sealed evidence restriction"),
                duration_us,
            ));
        }
        None
    }

    fn escalation_guards(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        duration_us: u64,
    ) -> Option<AuthorizationDecision> {
        if !within_scope(request) {
            return Some(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::HorizontalEscalation,
                summary(request, "resource is outside the subject's cases and scope"),
                duration_us,
            ));
        }
        // Nobody widens their own access, and permission and policy
        // administration belong to humans.
        let widens_own_access = request.action == Action::UserAssignScope
            && request.resource.resource_id == request.subject.subject_id;
        let administrative = matches!(
            request.action,
            Action::UserAssignScope
                | Action::UserRevokeScope
                | Action::PolicyActivate
                | Action::PolicySuspend
                | Action::PolicyRevoke
                | Action::PolicyRollback
        );
        if widens_own_access
            || (administrative && request.subject.subject_type != SubjectType::HumanUser)
        {
            return Some(AuthorizationDecision::denied(
                decision_id,
                &request.request_id,
                ReasonCode::VerticalEscalation,
                summary(request, "vertical privilege escalation blocked"),
                duration_us,
            ));
        }
        None
    }

    fn map_error(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        err: AuthError,
        duration_us: u64,
    ) -> AuthorizationDecision {
        let reason = match &err {
            AuthError::UnknownAction(_) => ReasonCode::UnknownAction,
            AuthError::UnknownSubject(_) => ReasonCode::UnknownSubject,
            AuthError::UnknownResource(_) => ReasonCode::UnknownResource,
            AuthError::StaleContext(_) => ReasonCode::StaleRequest,
            AuthError::BypassAttempt(_) => ReasonCode::BypassAttempt,
            AuthError::UnevaluableCondition(_) => ReasonCode::UnevaluableCondition,
            AuthError::AiBoundary(_) => ReasonCode::AiSelfPermission,
            AuthError::InvalidRequest(msg) if msg.contains("lifecycle") => {
                ReasonCode::MissingAttribute
            }
            AuthError::EvaluationFailed(msg) if msg.contains("missing required attribute") => {
                ReasonCode::MissingAttribute
            }
            _ => ReasonCode::EvaluationError,
        };
        let mut decision = AuthorizationDecision::denied(
            decision_id,
            &request.request_id,
            reason,
            err.to_string(),
            duration_us,
        );
        decision.security_audit_event = matches!(
            reason,
            ReasonCode::AiSelfPermission | ReasonCode::BypassAttempt
        );
        decision
    }
}

/// Whether the subject owns the resource or was granted its case or id.
///
/// Evidence and cases without either are out of everyone's reach. Other
/// resources without either are governed by policy alone.
fn within_scope(request: &AuthorizationRequest) -> bool {
    let (subject, resource) = (&request.subject, &request.resource);
    if resource.owner_reference.as_deref() == Some(subject.subject_id.as_str()) {
        return true;
    }
    let case = resource.case_reference.as_deref();
    if resource.owner_reference.is_none() && case.is_none() {
        return !matches!(
            resource.resource_type,
            ResourceType::Evidence | ResourceType::Case
        );
    }
    case.is_some_and(|c| subject.member_of_case(c))
        || subject.authorization_scope.iter().any(|scope| {
            *scope == resource.selector()
                || case.is_some_and(|c| *scope == format!("case:{c}") || scope == "case:*")
        })
}

fn summary(request: &AuthorizationRequest, note: &str) -> String {
    format!(
        "{note}; subject={}; type={}; action={}; resource={}:{}",
        request.subject.subject_id,
        request.subject.subject_type.as_str(),
        request.action.as_str(),
        request.resource.resource_type.as_str(),
        request.resource.resource_id
    )
}

/// Ignore non-applicable lifecycle states explicitly (documentation helper).
#[must_use]
pub fn lifecycle_blocks_authorization(state: PolicyLifecycle) -> bool {
    !matches!(state, PolicyLifecycle::Active)
}
