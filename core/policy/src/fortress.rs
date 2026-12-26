//! Fortress gate evaluator for HideEyeSaw defensive policy enforcement.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Policy evaluation errors (unexpected evaluator failures).
///
/// Kept for Fortress API stability; authorization uses [`crate::error::AuthError`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Evaluation input was incomplete.
    #[error("incomplete policy context: {0}")]
    IncompleteContext(String),
}

/// Fortress gate identifiers that can reject a change or action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FortressGate {
    /// Unsigned firmware must be rejected.
    UnsignedFirmware,
    /// Invalid content hashes must be rejected.
    InvalidHash,
    /// Hardware-incompatible updates must be rejected.
    IncompatibleHardware,
    /// Failed rollback capability must be rejected.
    FailedRollback,
    /// Disabled sandbox isolation must be rejected.
    DisabledSandboxIsolation,
    /// AI self-approval of high-impact actions must be rejected.
    AiSelfApproval,
    /// Missing provenance must be rejected.
    MissingProvenance,
    /// Bypassed audit logging must be rejected.
    BypassedAudit,
    /// Prohibited offensive capabilities must be rejected.
    ProhibitedCapability,
}

impl FortressGate {
    /// Human-readable rejection reason.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::UnsignedFirmware => "unsigned firmware is forbidden",
            Self::InvalidHash => "content hash is missing or invalid",
            Self::IncompatibleHardware => "target hardware is incompatible",
            Self::FailedRollback => "rollback capability is missing or failed",
            Self::DisabledSandboxIsolation => "sandbox isolation is disabled",
            Self::AiSelfApproval => "AI systems may not self-approve high-impact actions",
            Self::MissingProvenance => "provenance metadata is required",
            Self::BypassedAudit => "audit logging must not be bypassed",
            Self::ProhibitedCapability => "prohibited capability detected",
        }
    }
}

/// Context evaluated by Fortress gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FortressContext {
    /// Firmware/update package is cryptographically signed.
    pub firmware_signed: bool,
    /// Content hash is present and valid.
    pub hash_valid: bool,
    /// Target hardware is compatible.
    pub hardware_compatible: bool,
    /// Rollback plan exists and last rollback test passed.
    pub rollback_ready: bool,
    /// Sandbox isolation is enabled for sample execution.
    pub sandbox_isolation_enabled: bool,
    /// A human (not AI) provided required approval.
    pub human_approval_present: bool,
    /// Whether the action is high-impact and therefore requires human approval.
    pub high_impact_action: bool,
    /// Provenance metadata is present.
    pub provenance_present: bool,
    /// Audit logging is enabled and not bypassed.
    pub audit_enabled: bool,
    /// Action requests a prohibited capability.
    pub prohibited_capability_requested: bool,
}

/// Result of Fortress evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FortressDecision {
    /// Whether the action is allowed.
    pub allowed: bool,
    /// Gates that failed (empty when allowed).
    pub rejected_by: Vec<FortressGate>,
    /// Combined human-readable reasons.
    pub reasons: Vec<String>,
}

/// Evaluate Fortress gates against a context.
///
/// # Errors
/// Returns [`PolicyError`] only when the context itself is unusable.
pub fn evaluate_fortress(context: &FortressContext) -> Result<FortressDecision, PolicyError> {
    // Context is always structurally complete for this model; keep the Result
    // for future extension and API stability.
    let _ = context;
    let mut rejected_by = Vec::new();

    if !context.firmware_signed {
        rejected_by.push(FortressGate::UnsignedFirmware);
    }
    if !context.hash_valid {
        rejected_by.push(FortressGate::InvalidHash);
    }
    if !context.hardware_compatible {
        rejected_by.push(FortressGate::IncompatibleHardware);
    }
    if !context.rollback_ready {
        rejected_by.push(FortressGate::FailedRollback);
    }
    if !context.sandbox_isolation_enabled {
        rejected_by.push(FortressGate::DisabledSandboxIsolation);
    }
    if context.high_impact_action && !context.human_approval_present {
        rejected_by.push(FortressGate::AiSelfApproval);
    }
    if !context.provenance_present {
        rejected_by.push(FortressGate::MissingProvenance);
    }
    if !context.audit_enabled {
        rejected_by.push(FortressGate::BypassedAudit);
    }
    if context.prohibited_capability_requested {
        rejected_by.push(FortressGate::ProhibitedCapability);
    }

    let reasons = rejected_by
        .iter()
        .map(|gate| gate.reason().to_string())
        .collect();
    Ok(FortressDecision {
        allowed: rejected_by.is_empty(),
        rejected_by,
        reasons,
    })
}

/// Convenience helper: deny unless every Fortress gate passes.
#[must_use]
pub fn is_allowed(context: &FortressContext) -> bool {
    evaluate_fortress(context)
        .map(|decision| decision.allowed)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_context() -> FortressContext {
        FortressContext {
            firmware_signed: true,
            hash_valid: true,
            hardware_compatible: true,
            rollback_ready: true,
            sandbox_isolation_enabled: true,
            human_approval_present: true,
            high_impact_action: true,
            provenance_present: true,
            audit_enabled: true,
            prohibited_capability_requested: false,
        }
    }

    #[test]
    fn allows_clean_context() {
        let decision = evaluate_fortress(&clean_context()).unwrap();
        assert!(decision.allowed);
        assert!(decision.rejected_by.is_empty());
    }

    #[test]
    fn rejects_unsigned_firmware() {
        let mut ctx = clean_context();
        ctx.firmware_signed = false;
        let decision = evaluate_fortress(&ctx).unwrap();
        assert!(!decision.allowed);
        assert!(decision
            .rejected_by
            .contains(&FortressGate::UnsignedFirmware));
    }

    #[test]
    fn rejects_ai_self_approval_on_high_impact() {
        let mut ctx = clean_context();
        ctx.human_approval_present = false;
        let decision = evaluate_fortress(&ctx).unwrap();
        assert!(decision.rejected_by.contains(&FortressGate::AiSelfApproval));
    }

    #[test]
    fn rejects_prohibited_capability() {
        let mut ctx = clean_context();
        ctx.prohibited_capability_requested = true;
        let decision = evaluate_fortress(&ctx).unwrap();
        assert!(decision
            .rejected_by
            .contains(&FortressGate::ProhibitedCapability));
    }

    #[test]
    fn rejects_multiple_gate_failures() {
        let mut ctx = clean_context();
        ctx.hash_valid = false;
        ctx.audit_enabled = false;
        ctx.sandbox_isolation_enabled = false;
        let decision = evaluate_fortress(&ctx).unwrap();
        assert_eq!(decision.rejected_by.len(), 3);
    }
}
