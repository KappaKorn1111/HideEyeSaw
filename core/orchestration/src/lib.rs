//! Primary operating loop stages and human-approval gate state machine.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Orchestration errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OrchestrationError {
    /// Illegal stage transition.
    #[error("invalid transition from {from:?} to {to:?}")]
    InvalidTransition {
        /// Current stage.
        from: LoopStage,
        /// Requested stage.
        to: LoopStage,
    },
    /// High-impact action attempted without human approval.
    #[error("human approval required before stage {0:?}")]
    ApprovalRequired(LoopStage),
    /// Approval was already decided.
    #[error("approval gate already decided as {0:?}")]
    ApprovalAlreadyDecided(ApprovalState),
}

/// Primary operating loop stages (Prompt 01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopStage {
    /// Collect artifacts/evidence.
    Collect,
    /// Hash and preserve evidence.
    HashAndPreserve,
    /// Normalize content.
    Normalize,
    /// Analyze.
    Analyze,
    /// Detect.
    Detect,
    /// Score.
    Score,
    /// Human review.
    Review,
    /// Remediate (high-impact; requires approval).
    Remediate,
    /// Update (high-impact; requires approval).
    Update,
    /// Verify.
    Verify,
    /// Recover (high-impact; requires approval).
    Recover,
}

impl LoopStage {
    /// Ordered stage sequence.
    #[must_use]
    pub const fn sequence() -> &'static [Self] {
        &[
            Self::Collect,
            Self::HashAndPreserve,
            Self::Normalize,
            Self::Analyze,
            Self::Detect,
            Self::Score,
            Self::Review,
            Self::Remediate,
            Self::Update,
            Self::Verify,
            Self::Recover,
        ]
    }

    /// Whether the stage is high-impact and gated by human approval.
    #[must_use]
    pub const fn requires_human_approval(self) -> bool {
        matches!(self, Self::Remediate | Self::Update | Self::Recover)
    }

    /// Next stage in the primary loop, if any.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Collect => Some(Self::HashAndPreserve),
            Self::HashAndPreserve => Some(Self::Normalize),
            Self::Normalize => Some(Self::Analyze),
            Self::Analyze => Some(Self::Detect),
            Self::Detect => Some(Self::Score),
            Self::Score => Some(Self::Review),
            Self::Review => Some(Self::Remediate),
            Self::Remediate => Some(Self::Update),
            Self::Update => Some(Self::Verify),
            Self::Verify => Some(Self::Recover),
            Self::Recover => None,
        }
    }
}

/// Human approval gate states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// No approval requested yet.
    NotRequired,
    /// Waiting on a human decision.
    Pending,
    /// Human approved.
    Approved,
    /// Human rejected.
    Rejected,
}

/// Orchestrated job advancing through the operating loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobState {
    /// Job identifier.
    pub job_id: String,
    /// Current loop stage.
    pub stage: LoopStage,
    /// Approval gate state.
    pub approval: ApprovalState,
    /// Last transition timestamp.
    pub updated_at: DateTime<Utc>,
}

impl JobState {
    /// Create a new job at Collect.
    #[must_use]
    pub fn new(job_id: impl Into<String>) -> Self {
        Self {
            job_id: job_id.into(),
            stage: LoopStage::Collect,
            approval: ApprovalState::NotRequired,
            updated_at: Utc::now(),
        }
    }

    /// Advance to the next stage, enforcing approval gates.
    ///
    /// # Errors
    /// Returns [`OrchestrationError`] on illegal transitions or missing approval.
    pub fn advance(&mut self) -> Result<LoopStage, OrchestrationError> {
        let Some(next) = self.stage.next() else {
            return Err(OrchestrationError::InvalidTransition {
                from: self.stage,
                to: self.stage,
            });
        };
        if next.requires_human_approval() {
            match self.approval {
                ApprovalState::Approved => {}
                ApprovalState::Pending | ApprovalState::NotRequired => {
                    self.approval = ApprovalState::Pending;
                    self.updated_at = Utc::now();
                    return Err(OrchestrationError::ApprovalRequired(next));
                }
                ApprovalState::Rejected => {
                    return Err(OrchestrationError::ApprovalAlreadyDecided(
                        ApprovalState::Rejected,
                    ));
                }
            }
        }
        self.stage = next;
        if !self.stage.requires_human_approval() {
            self.approval = ApprovalState::NotRequired;
        }
        self.updated_at = Utc::now();
        Ok(self.stage)
    }

    /// Record a human approval decision while pending.
    ///
    /// # Errors
    /// Returns [`OrchestrationError`] when the gate is not pending.
    pub fn decide_approval(&mut self, approved: bool) -> Result<ApprovalState, OrchestrationError> {
        if self.approval != ApprovalState::Pending {
            return Err(OrchestrationError::ApprovalAlreadyDecided(self.approval));
        }
        self.approval = if approved {
            ApprovalState::Approved
        } else {
            ApprovalState::Rejected
        };
        self.updated_at = Utc::now();
        Ok(self.approval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advances_through_low_impact_stages() {
        let mut job = JobState::new("job-1");
        for expected in [
            LoopStage::HashAndPreserve,
            LoopStage::Normalize,
            LoopStage::Analyze,
            LoopStage::Detect,
            LoopStage::Score,
            LoopStage::Review,
        ] {
            assert_eq!(job.advance().unwrap(), expected);
        }
    }

    #[test]
    fn blocks_remediate_without_approval() {
        let mut job = JobState::new("job-1");
        for _ in 0..6 {
            job.advance().unwrap();
        }
        let err = job.advance().expect_err("remediate requires approval");
        assert!(matches!(
            err,
            OrchestrationError::ApprovalRequired(LoopStage::Remediate)
        ));
        assert_eq!(job.approval, ApprovalState::Pending);
    }

    #[test]
    fn allows_remediate_after_human_approval() {
        let mut job = JobState::new("job-1");
        for _ in 0..6 {
            job.advance().unwrap();
        }
        let _ = job.advance().expect_err("pending");
        job.decide_approval(true).unwrap();
        assert_eq!(job.advance().unwrap(), LoopStage::Remediate);
    }

    #[test]
    fn rejects_after_human_rejection() {
        let mut job = JobState::new("job-1");
        for _ in 0..6 {
            job.advance().unwrap();
        }
        let _ = job.advance().expect_err("pending");
        job.decide_approval(false).unwrap();
        let err = job.advance().expect_err("rejected");
        assert!(matches!(
            err,
            OrchestrationError::ApprovalAlreadyDecided(ApprovalState::Rejected)
        ));
    }

    #[test]
    fn sequence_matches_prompt01_operating_loop() {
        let labels: Vec<_> = LoopStage::sequence()
            .iter()
            .map(|stage| format!("{stage:?}"))
            .collect();
        assert_eq!(
            labels,
            vec![
                "Collect",
                "HashAndPreserve",
                "Normalize",
                "Analyze",
                "Detect",
                "Score",
                "Review",
                "Remediate",
                "Update",
                "Verify",
                "Recover",
            ]
        );
    }
}
