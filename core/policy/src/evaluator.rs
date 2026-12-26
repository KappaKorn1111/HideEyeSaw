//! Central HideEyeSaw authorization evaluator (deny-by-default, fail closed).

use std::time::Instant;

use hideeyesaw_domain::{Policy, PolicyEffect, PolicyLifecycle};
use serde_json::json;

use crate::ai_boundary::evaluate_ai_boundary;
use crate::approval::{approval_error_reason, ApprovalStore};
use crate::conditions::{collect_approval_requirement, collect_obligations, evaluate_conditions};
use crate::decision::{AuthorizationDecision, DecisionEffect, ReasonCode};
use crate::decision_log::{new_decision_id, DecisionLog, EnforcementPoint};
use crate::error::AuthError;
use crate::matcher::{match_action_selector, match_resource_selector, match_subject_selector};
use crate::request::AuthorizationRequest;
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
        }
    }

    /// Evaluate an authorization request (always logs a decision).
    #[must_use]
    pub fn evaluate(&self, request: &AuthorizationRequest) -> AuthorizationDecision {
        let started = Instant::now();
        let decision_id = new_decision_id();
        let duration = || started.elapsed().as_micros() as u64;

        let decision = match self.evaluate_inner(request, &decision_id, duration) {
            Ok(d) => d,
            Err(err) => self.map_error(request, &decision_id, err, duration()),
        };

        let _ = self
            .decision_log
            .record_decision(&decision, request, self.enforcement_point);
        decision
    }

    /// Simulate evaluation without recording a decision log entry or mutating approvals.
    #[must_use]
    pub fn simulate(&self, request: &AuthorizationRequest) -> AuthorizationDecision {
        let started = Instant::now();
        let decision_id = new_decision_id();
        let duration = || started.elapsed().as_micros() as u64;
        match self.evaluate_inner(request, &decision_id, duration) {
            Ok(mut d) => {
                d.redacted_context_summary = format!("simulation: {}", d.redacted_context_summary);
                d
            }
            Err(err) => {
                let mut d = self.map_error(request, &decision_id, err, duration());
                d.redacted_context_summary = format!("simulation: {}", d.redacted_context_summary);
                d
            }
        }
    }

    fn evaluate_inner(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        duration: impl Fn() -> u64,
    ) -> Result<AuthorizationDecision, AuthError> {
        // 1. Validate request
        request.validate()?;

        // Hard resource / integrity guards (before policy match).
        if let Some(d) = self.resource_guards(request, decision_id, duration()) {
            return Ok(d);
        }

        // AI Fortress boundary
        let ai = evaluate_ai_boundary(request);
        if ai.blocked {
            return Ok(AuthorizationDecision {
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

        // Among non-deny: prefer highest priority; require_approval wins over allow when both match at same or any priority?
        // Spec: require_approval produces pending_approval. If any matched non-deny is require_approval
        // at the winning priority band, pending. Take highest priority non-deny first.
        let mut grants: Vec<&Policy> = matched
            .iter()
            .filter(|p| p.effect != PolicyEffect::Deny)
            .collect();
        grants.sort_by(|a, b| b.priority.cmp(&a.priority));
        let top_priority = grants.first().map(|p| p.priority).unwrap_or(0);
        let top: Vec<&Policy> = grants
            .into_iter()
            .filter(|p| p.priority == top_priority)
            .collect();

        let require_approval = top
            .iter()
            .any(|p| p.effect == PolicyEffect::RequireApproval)
            || request.action.is_high_impact()
                && top.iter().any(|p| {
                    collect_approval_requirement(p).is_some()
                        || p.effect == PolicyEffect::RequireApproval
                });

        // Also: if any top policy is require_approval, pending.
        let winning_require = top
            .iter()
            .find(|p| p.effect == PolicyEffect::RequireApproval)
            .copied();
        let winning_allow = top
            .iter()
            .find(|p| p.effect == PolicyEffect::Allow)
            .copied();

        let chosen = winning_require.or(winning_allow).ok_or_else(|| {
            AuthError::EvaluationFailed("matched policies without grant effect".into())
        })?;

        let obligations = collect_obligations(chosen);
        let matched_ids: Vec<String> = top.iter().map(|p| p.id.to_string()).collect();
        let versions: Vec<String> = top.iter().map(|p| p.version.clone()).collect();

        if chosen.effect == PolicyEffect::RequireApproval
            || require_approval && winning_require.is_some()
        {
            return self.pending_or_approved(
                request,
                decision_id,
                chosen,
                matched_ids,
                versions,
                obligations,
                duration(),
            );
        }

        // High-impact with approval_requirement on allow policy still needs approval.
        if request.action.is_high_impact() && collect_approval_requirement(chosen).is_some() {
            return self.pending_or_approved(
                request,
                decision_id,
                chosen,
                matched_ids,
                versions,
                obligations,
                duration(),
            );
        }

        // AI export without approval already blocked; human allow path.
        Ok(AuthorizationDecision {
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
    ) -> Result<AuthorizationDecision, AuthError> {
        // Approval cannot override an explicit deny (already handled).
        if let Some(approval_id) = &request.environment.approval_context {
            match self.approvals.validate_for_request(
                approval_id,
                request,
                request.environment.current_time,
            ) {
                Ok(record) => {
                    let _ = self
                        .approvals
                        .mark_executed(approval_id, request.environment.current_time)?;
                    return Ok(AuthorizationDecision {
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
        let record = self.approvals.request_approval(
            request,
            chosen.version.clone(),
            ttl,
            two_person,
            reuse_allowed,
            format!("policy {} requires approval", chosen.id),
        )?;

        Ok(AuthorizationDecision {
            decision_id: decision_id.into(),
            request_id: request.request_id.clone(),
            effect: DecisionEffect::PendingApproval,
            reason_code: ReasonCode::PendingApproval,
            matched_policy_ids: matched_ids,
            policy_versions: versions,
            obligations,
            approval_required: true,
            approval_id: Some(record.approval_id),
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
        if request.resource.is_quarantined() {
            // Quarantine access only when an explicit matching policy later allows with quarantine_access.
            // Pre-check: if no chance — still let policy matching decide; but default path without
            // quarantine_access condition will fail in conditions. Here we only hard-deny when
            // action is not explicitly reading quarantine metadata and resource is quarantined
            // without subject attribute quarantine_clearance.
            let explicit = request
                .subject
                .attributes
                .get("quarantine_access")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
            if !explicit {
                // Defer to policy conditions; do not hard-deny here so policies with
                // quarantine_access=true can match. Resource quarantined without matching
                // policy still default-denies.
            }
        }
        if request.resource.is_sealed()
            && matches!(
                request.action,
                crate::action::Action::EvidenceAnnotate
                    | crate::action::Action::EvidenceDelete
                    | crate::action::Action::EvidenceSeal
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
        let _ = duration_us;
        None
    }

    fn escalation_guards(
        &self,
        request: &AuthorizationRequest,
        decision_id: &str,
        duration_us: u64,
    ) -> Option<AuthorizationDecision> {
        // Horizontal: accessing another owner's resource without case membership / scope.
        if let Some(owner) = &request.resource.owner_reference {
            if owner != &request.subject.subject_id
                && request.subject.subject_type == SubjectType::HumanUser
            {
                let same_case = request
                    .resource
                    .case_reference
                    .as_ref()
                    .is_some_and(|c| request.subject.member_of_case(c));
                let in_scope =
                    request.subject.authorization_scope.iter().any(|s| {
                        s == &request.resource.resource_id
                            || s == &format!(
                                "{}:{}",
                                request.resource.resource_type.as_str(),
                                request.resource.resource_id
                            )
                            || request.resource.case_reference.as_ref().is_some_and(|c| {
                                s == c || s == &format!("case:{c}") || s == "case:*"
                            })
                    });
                if !same_case && !in_scope && request.action.as_str().contains(".read") {
                    // Still allow if a policy later grants — do not hard deny here for all reads.
                    // Hard deny only when subject attributes claim cross_user without scope.
                    if request
                        .subject
                        .attributes
                        .get("force_horizontal_check")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    {
                        return Some(AuthorizationDecision::denied(
                            decision_id,
                            &request.request_id,
                            ReasonCode::HorizontalEscalation,
                            summary(request, "horizontal privilege escalation blocked"),
                            duration_us,
                        ));
                    }
                }
            }
        }
        // Vertical: AI or worker attempting administrative user scope assignment.
        if matches!(
            request.action,
            crate::action::Action::UserAssignScope
                | crate::action::Action::UserRevokeScope
                | crate::action::Action::PolicyActivate
        ) && !matches!(request.subject.subject_type, SubjectType::HumanUser)
            && request.subject.subject_type != SubjectType::SystemProcess
        {
            if request.subject.subject_type == SubjectType::AiAgent {
                return None; // handled by AI boundary
            }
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
