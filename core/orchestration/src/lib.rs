//! Primary operating loop stages and human-approval gate state machine.

use chrono::{DateTime, Utc};
use hideeyesaw_policy::{
    Action, AuthError, AuthorizationServices, Caller, EnforcementPoint, ReasonCode,
    ResourceAttributes, ResourceType,
};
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
    /// The caller may not decide this gate.
    #[error(transparent)]
    Refused(#[from] AuthError),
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
    /// Case the job works on, which scopes who may approve its gates.
    pub case_id: String,
    /// Subject that created the job, who may not approve its gates.
    pub created_by: String,
    stage: LoopStage,
    approval: ApprovalState,
    updated_at: DateTime<Utc>,
}

impl JobState {
    /// Create a new job at Collect.
    #[must_use]
    pub fn new(
        job_id: impl Into<String>,
        case_id: impl Into<String>,
        created_by: impl Into<String>,
    ) -> Self {
        Self {
            job_id: job_id.into(),
            case_id: case_id.into(),
            created_by: created_by.into(),
            stage: LoopStage::Collect,
            approval: ApprovalState::NotRequired,
            updated_at: Utc::now(),
        }
    }

    /// Current loop stage.
    #[must_use]
    pub const fn stage(&self) -> LoopStage {
        self.stage
    }

    /// State of the gate before the next stage.
    #[must_use]
    pub const fn approval(&self) -> ApprovalState {
        self.approval
    }

    /// Last transition timestamp.
    #[must_use]
    pub const fn updated_at(&self) -> DateTime<Utc> {
        self.updated_at
    }

    /// Advance to the next stage. Every gated stage needs its own approval.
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
        self.approval = ApprovalState::NotRequired;
        self.updated_at = Utc::now();
        Ok(self.stage)
    }

    /// Decide the pending gate. The caller must be permitted to approve jobs of
    /// this case and must not have created the job. The decision is logged.
    ///
    /// # Errors
    /// Returns [`OrchestrationError`] when the gate is not pending or the caller
    /// may not decide it.
    pub fn decide_approval(
        &mut self,
        authorization: &AuthorizationServices,
        caller: impl Into<Caller>,
        approved: bool,
    ) -> Result<ApprovalState, OrchestrationError> {
        if self.approval != ApprovalState::Pending {
            return Err(OrchestrationError::ApprovalAlreadyDecided(self.approval));
        }
        let caller = caller.into();
        let action = Action::JobApprove;
        if caller.actor_id == self.created_by {
            authorization.refuse(
                &caller,
                action.as_str(),
                ResourceType::Job.as_str(),
                &self.job_id,
                ReasonCode::SelfApproval,
                EnforcementPoint::BackgroundJob,
            );
            return Err(
                AuthError::Unauthorized("the creator of a job cannot approve it".into()).into(),
            );
        }
        let mut job =
            ResourceAttributes::new(ResourceType::Job, &self.job_id, "blocked", self.updated_at)
                .in_case(&self.case_id);
        job.created_by = Some(self.created_by.clone());
        let next = self.stage.next();
        authorization.authorize(
            &caller,
            action,
            job,
            &[format!("stage:{next:?}"), format!("approved:{approved}")],
            action.as_str(),
            EnforcementPoint::BackgroundJob,
        )?;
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
    use hideeyesaw_policy::{DecisionQuery, SubjectType};

    fn job() -> JobState {
        JobState::new("job-1", "A", "analyst")
    }

    fn at_remediation_gate() -> JobState {
        let mut job = job();
        for _ in 0..6 {
            job.advance().unwrap();
        }
        let err = job.advance().expect_err("remediate requires approval");
        assert_eq!(
            err,
            OrchestrationError::ApprovalRequired(LoopStage::Remediate)
        );
        job
    }

    fn authorization() -> AuthorizationServices {
        const AT: EnforcementPoint = EnforcementPoint::BackgroundJob;
        let auth = AuthorizationServices::in_memory().unwrap();
        auth.bootstrap(&["admin-a".into(), "admin-b".into()])
            .unwrap();
        for (id, kind, role, case) in [
            ("reviewer", SubjectType::HumanUser, "reviewer", "A"),
            ("elsewhere", SubjectType::HumanUser, "reviewer", "B"),
            ("analyst", SubjectType::HumanUser, "reviewer", "A"),
            ("custodian", SubjectType::HumanUser, "custodian", "A"),
            ("agent", SubjectType::AiAgent, "reviewer", "A"),
        ] {
            let admin = Caller::from("admin-a");
            auth.register_subject(&admin, id, kind, AT).unwrap();
            let (roles, cases) = ([role.to_string()], [case.to_string()]);
            let Err(AuthError::ApprovalRequired(approval)) =
                auth.grant(&admin, id, &roles, &cases, AT)
            else {
                panic!("granting access must need approval");
            };
            auth.approve(&"admin-b".into(), &approval, "enrolment", AT)
                .unwrap();
            let admin = Caller::with_approval("admin-a", approval);
            auth.grant(&admin, id, &roles, &cases, AT).unwrap();
        }
        auth
    }

    #[test]
    fn advances_through_low_impact_stages() {
        let mut job = job();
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
        let mut job = at_remediation_gate();
        assert_eq!(job.approval(), ApprovalState::Pending);
        assert!(job.advance().is_err());
        assert_eq!(job.stage(), LoopStage::Review);
    }

    #[test]
    fn every_gated_stage_needs_its_own_approval() {
        let auth = authorization();
        let mut job = at_remediation_gate();
        job.decide_approval(&auth, "reviewer", true).unwrap();
        assert_eq!(job.advance().unwrap(), LoopStage::Remediate);
        assert_eq!(
            job.advance(),
            Err(OrchestrationError::ApprovalRequired(LoopStage::Update))
        );
        job.decide_approval(&auth, "reviewer", true).unwrap();
        assert_eq!(job.advance().unwrap(), LoopStage::Update);
        assert_eq!(job.advance().unwrap(), LoopStage::Verify);
        assert_eq!(
            job.advance(),
            Err(OrchestrationError::ApprovalRequired(LoopStage::Recover))
        );
    }

    #[test]
    fn only_a_reviewer_of_the_case_who_did_not_create_the_job_may_decide() {
        let auth = authorization();
        for caller in ["analyst", "elsewhere", "custodian", "agent", "stranger"] {
            let mut job = at_remediation_gate();
            for approved in [true, false] {
                let err = job.decide_approval(&auth, caller, approved).unwrap_err();
                assert!(
                    matches!(err, OrchestrationError::Refused(_)),
                    "{caller}: {err}"
                );
            }
            assert_eq!(job.approval(), ApprovalState::Pending, "{caller}");
            assert!(job.advance().is_err(), "{caller}");

            let logged = auth
                .query_decisions(
                    &"admin-a".into(),
                    &DecisionQuery {
                        subject_id: Some(caller.into()),
                        action: Some("job.approve".into()),
                        resource_id: Some("job-1".into()),
                        limit: 10,
                    },
                    EnforcementPoint::BackgroundJob,
                )
                .unwrap();
            assert_eq!(logged.len(), 2, "{caller}");
        }
    }

    #[test]
    fn rejects_after_human_rejection() {
        let auth = authorization();
        let mut job = at_remediation_gate();
        job.decide_approval(&auth, "reviewer", false).unwrap();
        assert_eq!(
            job.advance(),
            Err(OrchestrationError::ApprovalAlreadyDecided(
                ApprovalState::Rejected
            ))
        );
        assert!(job.decide_approval(&auth, "reviewer", true).is_err());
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
