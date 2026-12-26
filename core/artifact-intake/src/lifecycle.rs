//! Intake lifecycle state machine.

use crate::error::IntakeError;
use serde::{Deserialize, Serialize};

/// Intake processing states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntakeState {
    /// Input reference received.
    Received,
    /// Authorization and path preflight.
    Preflight,
    /// Hashing content.
    Hashing,
    /// Media type detected.
    TypeDetected,
    /// Validating size/content/policy.
    Validating,
    /// Parsing supported content.
    Parsing,
    /// Normalized manifest generated.
    ManifestGenerated,
    /// Accepted into trusted evidence path.
    Accepted,
    /// Quarantined for review.
    Quarantined,
    /// Rejected before storage.
    Rejected,
    /// Failed unexpectedly.
    Failed,
}

impl IntakeState {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Preflight => "preflight",
            Self::Hashing => "hashing",
            Self::TypeDetected => "type_detected",
            Self::Validating => "validating",
            Self::Parsing => "parsing",
            Self::ManifestGenerated => "manifest_generated",
            Self::Accepted => "accepted",
            Self::Quarantined => "quarantined",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
        }
    }

    /// Whether this is a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Quarantined | Self::Rejected | Self::Failed
        )
    }

    /// Whether the state is still actively processing.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !self.is_terminal()
    }
}

impl std::fmt::Display for IntakeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Assert a minimum valid intake lifecycle transition.
///
/// # Errors
/// Returns [`IntakeError::InvalidTransition`] when the transition is not allowed.
pub fn assert_intake_transition(from: IntakeState, to: IntakeState) -> Result<(), IntakeError> {
    if from == to {
        return Ok(());
    }
    // Any active state may fail.
    if to == IntakeState::Failed && from.is_active() {
        return Ok(());
    }
    let allowed = matches!(
        (from, to),
        (IntakeState::Received, IntakeState::Preflight)
            | (IntakeState::Preflight, IntakeState::Hashing)
            | (IntakeState::Hashing, IntakeState::TypeDetected)
            | (IntakeState::TypeDetected, IntakeState::Validating)
            | (IntakeState::Validating, IntakeState::Parsing)
            | (IntakeState::Validating, IntakeState::Quarantined)
            | (IntakeState::Validating, IntakeState::Rejected)
            | (IntakeState::Parsing, IntakeState::ManifestGenerated)
            | (IntakeState::ManifestGenerated, IntakeState::Accepted)
            | (IntakeState::ManifestGenerated, IntakeState::Quarantined)
            | (IntakeState::Parsing, IntakeState::Quarantined)
            | (IntakeState::Parsing, IntakeState::Rejected)
            | (IntakeState::Preflight, IntakeState::Rejected)
            | (IntakeState::Preflight, IntakeState::Quarantined)
            | (IntakeState::Hashing, IntakeState::Quarantined)
            | (IntakeState::Hashing, IntakeState::Rejected)
            | (IntakeState::TypeDetected, IntakeState::Quarantined)
            | (IntakeState::TypeDetected, IntakeState::Rejected)
    );
    if allowed {
        Ok(())
    } else {
        Err(IntakeError::InvalidTransition {
            from: from.as_str().to_string(),
            to: to.as_str().to_string(),
        })
    }
}

/// Mutable lifecycle tracker that records transitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeLifecycle {
    /// Current state.
    pub state: IntakeState,
    /// Ordered transition history (from, to).
    pub history: Vec<(IntakeState, IntakeState)>,
}

impl IntakeLifecycle {
    /// Start in `received`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: IntakeState::Received,
            history: Vec::new(),
        }
    }

    /// Transition to `to`, recording history.
    ///
    /// # Errors
    /// Returns [`IntakeError::InvalidTransition`] when invalid.
    pub fn transition(&mut self, to: IntakeState) -> Result<(), IntakeError> {
        assert_intake_transition(self.state, to)?;
        self.history.push((self.state, to));
        self.state = to;
        Ok(())
    }
}

impl Default for IntakeLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_transitions() {
        let mut life = IntakeLifecycle::new();
        life.transition(IntakeState::Preflight).unwrap();
        life.transition(IntakeState::Hashing).unwrap();
        life.transition(IntakeState::TypeDetected).unwrap();
        life.transition(IntakeState::Validating).unwrap();
        life.transition(IntakeState::Parsing).unwrap();
        life.transition(IntakeState::ManifestGenerated).unwrap();
        life.transition(IntakeState::Accepted).unwrap();
    }

    #[test]
    fn rejects_invalid_skip() {
        let err =
            assert_intake_transition(IntakeState::Received, IntakeState::Accepted).unwrap_err();
        assert!(matches!(err, IntakeError::InvalidTransition { .. }));
    }

    #[test]
    fn active_may_fail() {
        assert_intake_transition(IntakeState::Parsing, IntakeState::Failed).unwrap();
    }
}
