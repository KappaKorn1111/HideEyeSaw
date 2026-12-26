//! Explicit action registry for protected HideEyeSaw resources.

use serde::{Deserialize, Serialize};

use crate::error::AuthError;

/// Registered authorization actions. Unknown actions are denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Action {
    // User
    /// Read user.
    UserRead,
    /// Create user.
    UserCreate,
    /// Update user.
    UserUpdate,
    /// Disable user.
    UserDisable,
    /// Assign user scope.
    UserAssignScope,
    /// Revoke user scope.
    UserRevokeScope,
    // Case
    /// Create case.
    CaseCreate,
    /// Read case.
    CaseRead,
    /// Update case.
    CaseUpdate,
    /// Assign case.
    CaseAssign,
    /// Close case.
    CaseClose,
    /// Archive case.
    CaseArchive,
    /// Export case.
    CaseExport,
    // Evidence
    /// Ingest evidence.
    EvidenceIngest,
    /// Read evidence.
    EvidenceRead,
    /// Inspect evidence.
    EvidenceInspect,
    /// Annotate evidence.
    EvidenceAnnotate,
    /// Verify evidence.
    EvidenceVerify,
    /// Seal evidence.
    EvidenceSeal,
    /// Export evidence.
    EvidenceExport,
    /// Archive evidence.
    EvidenceArchive,
    /// Retain evidence.
    EvidenceRetain,
    /// Delete evidence.
    EvidenceDelete,
    // Job
    /// Create job.
    JobCreate,
    /// Read job.
    JobRead,
    /// Cancel job.
    JobCancel,
    /// Retry job.
    JobRetry,
    /// Approve job.
    JobApprove,
    /// Execute job.
    JobExecute,
    /// Inspect job output.
    JobInspectOutput,
    // Device
    /// Read device.
    DeviceRead,
    /// Register device.
    DeviceRegister,
    /// Update device metadata.
    DeviceUpdateMetadata,
    /// Attest device.
    DeviceAttest,
    /// Quarantine device.
    DeviceQuarantine,
    /// Release device.
    DeviceRelease,
    /// Revoke device.
    DeviceRevoke,
    // Update
    /// Create update.
    UpdateCreate,
    /// Read update.
    UpdateRead,
    /// Validate update.
    UpdateValidate,
    /// Sign update.
    UpdateSign,
    /// Stage update.
    UpdateStage,
    /// Install update.
    UpdateInstall,
    /// Rollback update.
    UpdateRollback,
    /// Revoke update.
    UpdateRevoke,
    /// Export update.
    UpdateExport,
    // Policy administration (least-privilege split)
    /// Create draft policy.
    PolicyCreate,
    /// Read policy.
    PolicyRead,
    /// Review policy.
    PolicyReview,
    /// Activate policy.
    PolicyActivate,
    /// Suspend policy.
    PolicySuspend,
    /// Revoke policy.
    PolicyRevoke,
    /// Archive policy.
    PolicyArchive,
    /// Simulate policy.
    PolicySimulate,
    /// Rollback policy version.
    PolicyRollback,
    /// Export decision log.
    DecisionLogExport,
    /// Release evidence from quarantine.
    EvidenceRelease,
    /// Reject quarantined evidence.
    EvidenceReject,
    /// Query and verify the decision log.
    DecisionLogRead,
    /// Archive a decision-log snapshot.
    DecisionLogArchive,
    /// Read an approval request.
    ApprovalRead,
    /// Approve or reject an approval request.
    ApprovalDecide,
    /// Cancel one's own approval request.
    ApprovalCancel,
    /// Inspect vault-wide state.
    VaultInspect,
    /// Change vault encryption configuration.
    VaultConfigure,
    /// Discard an incomplete ingest.
    VaultRepair,
}

impl Action {
    /// Canonical dotted action string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserRead => "user.read",
            Self::UserCreate => "user.create",
            Self::UserUpdate => "user.update",
            Self::UserDisable => "user.disable",
            Self::UserAssignScope => "user.assign_scope",
            Self::UserRevokeScope => "user.revoke_scope",
            Self::CaseCreate => "case.create",
            Self::CaseRead => "case.read",
            Self::CaseUpdate => "case.update",
            Self::CaseAssign => "case.assign",
            Self::CaseClose => "case.close",
            Self::CaseArchive => "case.archive",
            Self::CaseExport => "case.export",
            Self::EvidenceIngest => "evidence.ingest",
            Self::EvidenceRead => "evidence.read",
            Self::EvidenceInspect => "evidence.inspect",
            Self::EvidenceAnnotate => "evidence.annotate",
            Self::EvidenceVerify => "evidence.verify",
            Self::EvidenceSeal => "evidence.seal",
            Self::EvidenceExport => "evidence.export",
            Self::EvidenceArchive => "evidence.archive",
            Self::EvidenceRetain => "evidence.retain",
            Self::EvidenceDelete => "evidence.delete",
            Self::JobCreate => "job.create",
            Self::JobRead => "job.read",
            Self::JobCancel => "job.cancel",
            Self::JobRetry => "job.retry",
            Self::JobApprove => "job.approve",
            Self::JobExecute => "job.execute",
            Self::JobInspectOutput => "job.inspect_output",
            Self::DeviceRead => "device.read",
            Self::DeviceRegister => "device.register",
            Self::DeviceUpdateMetadata => "device.update_metadata",
            Self::DeviceAttest => "device.attest",
            Self::DeviceQuarantine => "device.quarantine",
            Self::DeviceRelease => "device.release",
            Self::DeviceRevoke => "device.revoke",
            Self::UpdateCreate => "update.create",
            Self::UpdateRead => "update.read",
            Self::UpdateValidate => "update.validate",
            Self::UpdateSign => "update.sign",
            Self::UpdateStage => "update.stage",
            Self::UpdateInstall => "update.install",
            Self::UpdateRollback => "update.rollback",
            Self::UpdateRevoke => "update.revoke",
            Self::UpdateExport => "update.export",
            Self::PolicyCreate => "policy.create",
            Self::PolicyRead => "policy.read",
            Self::PolicyReview => "policy.review",
            Self::PolicyActivate => "policy.activate",
            Self::PolicySuspend => "policy.suspend",
            Self::PolicyRevoke => "policy.revoke",
            Self::PolicyArchive => "policy.archive",
            Self::PolicySimulate => "policy.simulate",
            Self::PolicyRollback => "policy.rollback",
            Self::DecisionLogExport => "decision_log.export",
            Self::EvidenceRelease => "evidence.release",
            Self::EvidenceReject => "evidence.reject",
            Self::DecisionLogRead => "decision_log.read",
            Self::DecisionLogArchive => "decision_log.archive",
            Self::ApprovalRead => "approval.read",
            Self::ApprovalDecide => "approval.decide",
            Self::ApprovalCancel => "approval.cancel",
            Self::VaultInspect => "vault.inspect",
            Self::VaultConfigure => "vault.configure",
            Self::VaultRepair => "vault.repair",
        }
    }

    /// All registered actions.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &ALL_ACTIONS
    }

    /// Resource family the action applies to (the part before the dot).
    #[must_use]
    pub fn family(self) -> &'static str {
        self.as_str().split('.').next().unwrap_or_default()
    }

    /// Whether this action always needs human approval, even when the matching
    /// policy is a plain allow.
    #[must_use]
    pub const fn is_high_impact(self) -> bool {
        matches!(
            self,
            Self::EvidenceExport
                | Self::EvidenceDelete
                | Self::EvidenceSeal
                | Self::PolicyActivate
                | Self::PolicyRevoke
                | Self::PolicySuspend
                | Self::PolicyRollback
                | Self::UpdateSign
                | Self::UpdateInstall
                | Self::DeviceRelease
                | Self::DeviceRevoke
                | Self::JobExecute
                | Self::UserAssignScope
                | Self::UserRevokeScope
                | Self::UserDisable
                | Self::DecisionLogExport
                | Self::CaseExport
                | Self::UpdateRevoke
                | Self::EvidenceRelease
                | Self::VaultConfigure
        )
    }

    /// Whether only a human may approve this action.
    #[must_use]
    pub const fn requires_human_approver(self) -> bool {
        self.is_high_impact()
    }
}

impl TryFrom<String> for Action {
    type Error = AuthError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        parse_action(&raw)
    }
}

impl From<Action> for String {
    fn from(action: Action) -> Self {
        action.as_str().into()
    }
}

const ALL_ACTIONS: [Action; 66] = [
    Action::UserRead,
    Action::UserCreate,
    Action::UserUpdate,
    Action::UserDisable,
    Action::UserAssignScope,
    Action::UserRevokeScope,
    Action::CaseCreate,
    Action::CaseRead,
    Action::CaseUpdate,
    Action::CaseAssign,
    Action::CaseClose,
    Action::CaseArchive,
    Action::CaseExport,
    Action::EvidenceIngest,
    Action::EvidenceRead,
    Action::EvidenceInspect,
    Action::EvidenceAnnotate,
    Action::EvidenceVerify,
    Action::EvidenceSeal,
    Action::EvidenceExport,
    Action::EvidenceArchive,
    Action::EvidenceRetain,
    Action::EvidenceDelete,
    Action::JobCreate,
    Action::JobRead,
    Action::JobCancel,
    Action::JobRetry,
    Action::JobApprove,
    Action::JobExecute,
    Action::JobInspectOutput,
    Action::DeviceRead,
    Action::DeviceRegister,
    Action::DeviceUpdateMetadata,
    Action::DeviceAttest,
    Action::DeviceQuarantine,
    Action::DeviceRelease,
    Action::DeviceRevoke,
    Action::UpdateCreate,
    Action::UpdateRead,
    Action::UpdateValidate,
    Action::UpdateSign,
    Action::UpdateStage,
    Action::UpdateInstall,
    Action::UpdateRollback,
    Action::UpdateRevoke,
    Action::UpdateExport,
    Action::PolicyCreate,
    Action::PolicyRead,
    Action::PolicyReview,
    Action::PolicyActivate,
    Action::PolicySuspend,
    Action::PolicyRevoke,
    Action::PolicyArchive,
    Action::PolicySimulate,
    Action::PolicyRollback,
    Action::DecisionLogExport,
    Action::EvidenceRelease,
    Action::EvidenceReject,
    Action::DecisionLogRead,
    Action::DecisionLogArchive,
    Action::ApprovalRead,
    Action::ApprovalDecide,
    Action::ApprovalCancel,
    Action::VaultInspect,
    Action::VaultConfigure,
    Action::VaultRepair,
];

/// Parse a dotted action string. Unknown actions error (caller must deny+log).
///
/// # Errors
/// Returns [`AuthError::UnknownAction`] for unregistered actions.
pub fn parse_action(raw: &str) -> Result<Action, AuthError> {
    let trimmed = raw.trim();
    for action in Action::all() {
        if action.as_str() == trimmed {
            return Ok(*action);
        }
    }
    Err(AuthError::UnknownAction(trimmed.to_string()))
}

/// Whether `raw` is a registered action.
#[must_use]
pub fn is_known_action(raw: &str) -> bool {
    parse_action(raw).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_and_rejects_unknown() {
        assert_eq!(parse_action("evidence.seal").unwrap(), Action::EvidenceSeal);
        assert!(parse_action("evidence.hack").is_err());
        assert!(Action::EvidenceSeal.is_high_impact());
        assert!(!Action::EvidenceRead.is_high_impact());
    }

    #[test]
    fn registry_covers_prompt07_resource_families() {
        let joined: String = Action::all()
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>()
            .join(",");
        for prefix in ["user.", "case.", "evidence.", "job.", "device.", "update."] {
            assert!(joined.contains(prefix), "missing family {prefix}");
        }
    }
}
