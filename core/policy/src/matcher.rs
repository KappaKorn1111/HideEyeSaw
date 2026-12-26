//! Deterministic subject / action / resource selector matching.

use crate::action::Action;
use crate::resource::ResourceAttributes;
use crate::subject::Subject;

/// Match a policy subject selector against a subject.
///
/// Supported forms:
/// - `*`
/// - `subject_type:*` (e.g. `human_user:*`, `ai_agent:*`)
/// - `role:<name>`
/// - `subject:<id>` / bare subject id
/// - `service_identity:<id>` / `ai_agent:<id>` / etc.
#[must_use]
pub fn match_subject_selector(selector: &str, subject: &Subject) -> bool {
    let selector = selector.trim();
    if selector.is_empty() {
        return false;
    }
    if selector == "*" {
        return true;
    }
    if let Some((prefix, rest)) = selector.split_once(':') {
        match prefix {
            "role" => return subject.has_role(rest),
            "subject" => return subject.subject_id == rest || rest == "*",
            "group" => {
                return subject
                    .attr_str("group")
                    .is_some_and(|g| g == rest || rest == "*");
            }
            other => {
                if let Some(st) = crate::subject::SubjectType::parse(other) {
                    if subject.subject_type != st {
                        return false;
                    }
                    return rest == "*" || rest == subject.subject_id;
                }
            }
        }
    }
    subject.subject_id == selector
}

/// Match a policy action selector against a request action.
///
/// Supported forms: exact action string, `*`, or `family.*` (e.g. `evidence.*`).
#[must_use]
pub fn match_action_selector(selector: &str, action: Action) -> bool {
    let selector = selector.trim();
    if selector == "*" {
        return true;
    }
    if selector == action.as_str() {
        return true;
    }
    if let Some(prefix) = selector.strip_suffix(".*") {
        return action.as_str().starts_with(&format!("{prefix}."));
    }
    false
}

/// Match a policy resource selector against resource attributes.
///
/// Supported forms:
/// - `*`
/// - `type:*` (e.g. `evidence:*`)
/// - `type:<id>`
/// - bare resource id
#[must_use]
pub fn match_resource_selector(selector: &str, resource: &ResourceAttributes) -> bool {
    let selector = selector.trim();
    if selector.is_empty() {
        return false;
    }
    if selector == "*" {
        return true;
    }
    if let Some((rtype, rest)) = selector.split_once(':') {
        if resource.resource_type.as_str() != rtype {
            return false;
        }
        return rest == "*" || rest == resource.resource_id;
    }
    resource.resource_id == selector
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::ResourceType;
    use crate::subject::{AuthenticationContext, IdentityStatus, Subject, SubjectType};
    use chrono::Utc;
    use serde_json::{json, Map};

    fn subject(role: &str) -> Subject {
        let mut attributes = Map::new();
        attributes.insert("role".into(), json!(role));
        Subject {
            subject_id: "user-1".into(),
            subject_type: SubjectType::HumanUser,
            identity_status: IdentityStatus::Active,
            attributes,
            authentication_context: AuthenticationContext {
                authentication_strength: "mfa".into(),
                session_id: Some("s1".into()),
                authenticated_at: Utc::now(),
                method: "test".into(),
            },
            authorization_scope: vec!["case:c1".into()],
            effective_permissions: vec![],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn resource() -> ResourceAttributes {
        ResourceAttributes {
            resource_id: "e1".into(),
            resource_type: ResourceType::Evidence,
            owner_reference: None,
            classification: None,
            lifecycle_state: "validated".into(),
            case_reference: Some("c1".into()),
            device_reference: None,
            provenance_status: Some("present".into()),
            integrity_status: Some("valid".into()),
            quarantine_status: None,
            sensitivity: None,
            created_by: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            attributes: Map::new(),
        }
    }

    #[test]
    fn subject_role_and_type_selectors() {
        let s = subject("analyst");
        assert!(match_subject_selector("role:analyst", &s));
        assert!(!match_subject_selector("role:admin", &s));
        assert!(match_subject_selector("human_user:*", &s));
        assert!(!match_subject_selector("ai_agent:*", &s));
        assert!(match_subject_selector("subject:user-1", &s));
    }

    #[test]
    fn action_and_resource_selectors() {
        assert!(match_action_selector("evidence.seal", Action::EvidenceSeal));
        assert!(match_action_selector("evidence.*", Action::EvidenceSeal));
        assert!(!match_action_selector("case.*", Action::EvidenceSeal));
        let r = resource();
        assert!(match_resource_selector("evidence:*", &r));
        assert!(match_resource_selector("evidence:e1", &r));
        assert!(!match_resource_selector("case:*", &r));
    }
}
