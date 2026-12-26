//! HideEyeSaw policy authorization engine and Fortress gate evaluator.
//!
//! The authorization evaluator is deny-by-default, fail-closed, and always
//! records an append-only policy decision log. Fortress gates remain available
//! via [`evaluate_fortress`] for vault/update integrity checks.

#![forbid(unsafe_code)]
#![allow(
    clippy::module_name_repetitions,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::needless_pass_by_value,
    clippy::unused_self,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::items_after_statements,
    clippy::manual_let_else,
    clippy::redundant_closure_for_method_calls,
    clippy::assigning_clones,
    clippy::map_unwrap_or,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::match_same_arms,
    clippy::option_if_let_else
)]

pub mod action;
pub mod admin;
pub mod ai_boundary;
pub mod approval;
pub mod commands;
pub mod conditions;
mod database;
pub mod decision;
pub mod decision_log;
pub mod directory;
pub mod enforcement;
pub mod error;
pub mod evaluator;
pub mod fortress;
pub mod matcher;
pub mod request;
pub mod resource;
pub mod services;
pub mod store;
pub mod subject;

pub use action::{is_known_action, parse_action, Action};
pub use admin::{
    activate_policy, archive_policy, compare_policy_versions, create_policy, review_policy,
    revise_policy, revoke_policy, rollback_policy_version, stored_version, suspend_policy,
    validate_policy, PolicyDraft,
};
pub use approval::{ApprovalRecord, ApprovalState, ApprovalStore, ApproverType};
pub use commands::{run_command, CommandResult, PolicyCommand};
pub use decision::{AuthorizationDecision, DecisionEffect, ReasonCode};
pub use decision_log::{DecisionLog, DecisionLogRecord, DecisionQuery, EnforcementPoint};
pub use directory::{new_subject, SubjectDirectory};
pub use enforcement::{authorize_or_deny, deny_message, require_effect};
pub use error::AuthError;
pub use evaluator::AuthorizationEvaluator;
pub use fortress::{
    evaluate_fortress, is_allowed, FortressContext, FortressDecision, FortressGate, PolicyError,
};
pub use request::{AuthorizationRequest, EnvironmentContext};
pub use resource::{ResourceAttributes, ResourceType};
pub use services::{content_scope, require_allow, AuthorizationServices, Caller};
pub use store::{InMemoryPolicyStore, PolicyStore, SqlitePolicyStore};
pub use subject::{AuthenticationContext, IdentityStatus, Subject, SubjectType};
