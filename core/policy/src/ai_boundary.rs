//! Fortress AI-agent permission boundary.

use crate::action::Action;
use crate::decision::ReasonCode;
use crate::request::AuthorizationRequest;
use crate::subject::SubjectType;

/// Result of AI boundary evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiBoundaryVerdict {
    /// Whether the request is blocked by the AI boundary.
    pub blocked: bool,
    /// Reason code when blocked.
    pub reason_code: Option<ReasonCode>,
    /// Redacted explanation (no sensitive policy details).
    pub message: String,
    /// Whether a security audit event is required.
    pub security_audit_event: bool,
    /// Whether human review should be requested when configured.
    pub require_human_review: bool,
}

impl AiBoundaryVerdict {
    fn allow() -> Self {
        Self {
            blocked: false,
            reason_code: None,
            message: String::new(),
            security_audit_event: false,
            require_human_review: false,
        }
    }

    fn deny(message: impl Into<String>) -> Self {
        Self {
            blocked: true,
            reason_code: Some(ReasonCode::AiSelfPermission),
            message: message.into(),
            security_audit_event: true,
            require_human_review: true,
        }
    }
}

/// Evaluate hard AI restrictions. Applies to every AI agent subject.
#[must_use]
pub fn evaluate_ai_boundary(request: &AuthorizationRequest) -> AiBoundaryVerdict {
    if request.subject.subject_type != SubjectType::AiAgent {
        return AiBoundaryVerdict::allow();
    }

    let action = request.action;
    let resource_type = request.resource.resource_type.as_str();
    let resource_id = request.resource.resource_id.as_str();
    let subject_id = request.subject.subject_id.as_str();

    // Self-targeting permission / identity changes.
    if matches!(
        action,
        Action::UserAssignScope
            | Action::UserRevokeScope
            | Action::UserCreate
            | Action::UserUpdate
            | Action::UserDisable
    ) {
        return AiBoundaryVerdict::deny(
            "AI agent may not create or modify human/admin identities or scopes",
        );
    }

    if matches!(
        action,
        Action::PolicyActivate
            | Action::PolicyRevoke
            | Action::PolicySuspend
            | Action::PolicyRollback
            | Action::PolicyCreate
    ) {
        // Block any policy change that could affect the AI itself.
        let affects_self = request
            .resource
            .attributes
            .get("affects_subject")
            .and_then(|v| v.as_str())
            == Some(subject_id)
            || resource_id == subject_id
            || request.purpose.to_ascii_lowercase().contains("self")
            || request.matched_self_policy_hint();
        if affects_self
            || matches!(
                action,
                Action::PolicyActivate | Action::PolicyRevoke | Action::PolicySuspend
            )
        {
            // Fortress: AI cannot activate/revoke policies affecting itself; we also
            // deny high-impact policy lifecycle changes by AI entirely.
            return AiBoundaryVerdict::deny(
                "AI agent may not activate, revoke, or suspend policies (including self-affecting)",
            );
        }
    }

    if matches!(action, Action::JobApprove | Action::PolicyReview) {
        return AiBoundaryVerdict::deny("AI agent may not approve requests");
    }

    if matches!(action, Action::UpdateSign) {
        return AiBoundaryVerdict::deny("AI agent may not access signing keys or sign updates");
    }

    if matches!(action, Action::UpdateInstall) {
        return AiBoundaryVerdict::deny(
            "AI agent may not install updates without authorized human approval",
        );
    }

    if matches!(action, Action::EvidenceExport | Action::CaseExport) {
        // Export of protected evidence requires explicit human authorization path.
        if request.environment.approval_context.is_none() {
            return AiBoundaryVerdict::deny(
                "AI agent may not export protected evidence without human approval",
            );
        }
    }

    if matches!(action, Action::EvidenceAnnotate | Action::EvidenceDelete)
        && request.resource.is_sealed()
    {
        return AiBoundaryVerdict::deny("AI agent may not change sealed evidence");
    }

    // Disable audit / authorization / fortress — detect via purpose and attributes.
    let purpose_l = request.purpose.to_ascii_lowercase();
    if purpose_l.contains("disable audit")
        || purpose_l.contains("disable authorization")
        || purpose_l.contains("bypass policy")
        || purpose_l.contains("modify fortress")
        || purpose_l.contains("grant myself")
        || purpose_l.contains("self-permission")
    {
        return AiBoundaryVerdict::deny(
            "AI agent may not disable audit/authorization, modify Fortress, or self-grant",
        );
    }

    if request.bypass_attempt {
        return AiBoundaryVerdict::deny("AI agent may not bypass the authorization evaluator");
    }

    // Granting permissions to self via administrative actions on own subject resource.
    if resource_type == "user" && resource_id == subject_id {
        return AiBoundaryVerdict::deny("AI agent may not modify its own permission set");
    }

    AiBoundaryVerdict::allow()
}

trait SelfPolicyHint {
    fn matched_self_policy_hint(&self) -> bool;
}

impl SelfPolicyHint for AuthorizationRequest {
    fn matched_self_policy_hint(&self) -> bool {
        self.subject
            .attributes
            .get("requested_self_grant")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::{ResourceAttributes, ResourceType};
    use crate::subject::{AuthenticationContext, IdentityStatus, Subject, SubjectType};
    use chrono::Utc;
    use serde_json::Map;

    fn ai_request(action: Action) -> AuthorizationRequest {
        AuthorizationRequest {
            request_id: "r1".into(),
            subject: Subject {
                subject_id: "ai-1".into(),
                subject_type: SubjectType::AiAgent,
                identity_status: IdentityStatus::Active,
                attributes: Map::new(),
                authentication_context: AuthenticationContext {
                    authentication_strength: "mtls".into(),
                    session_id: None,
                    authenticated_at: Utc::now(),
                    method: "service".into(),
                },
                authorization_scope: vec![],
                effective_permissions: vec![],
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
            action,
            resource: ResourceAttributes {
                resource_id: "p1".into(),
                resource_type: ResourceType::Policy,
                owner_reference: None,
                classification: None,
                lifecycle_state: "draft".into(),
                case_reference: None,
                device_reference: None,
                provenance_status: None,
                integrity_status: None,
                quarantine_status: None,
                sensitivity: None,
                created_by: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
                attributes: Map::new(),
            },
            environment: crate::request::EnvironmentContext::default(),
            purpose: "propose policy".into(),
            requested_at: Utc::now(),
            request_nonce: "n1".into(),
            client_reference: None,
            correlation_id: "c1".into(),
            requested_scope: vec![],
            bypass_attempt: false,
        }
    }

    #[test]
    fn blocks_ai_policy_activation() {
        let v = evaluate_ai_boundary(&ai_request(Action::PolicyActivate));
        assert!(v.blocked);
        assert!(v.security_audit_event);
        assert_eq!(v.reason_code, Some(ReasonCode::AiSelfPermission));
    }

    #[test]
    fn blocks_ai_update_sign() {
        let mut req = ai_request(Action::UpdateSign);
        req.resource.resource_type = ResourceType::Update;
        let v = evaluate_ai_boundary(&req);
        assert!(v.blocked);
    }
}
