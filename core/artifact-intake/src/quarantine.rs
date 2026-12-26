//! Quarantine workflow — separate from trusted evidence storage.

use crate::custody::{CustodyChain, CustodyDetails};
use crate::error::{IntakeError, QuarantineReason};
use crate::hash::sha256_hex;
use chrono::{DateTime, Utc};
use hideeyesaw_policy::{
    Action, AuthorizationServices, Caller, DecisionEffect, EnforcementPoint, ReasonCode,
    ResourceAttributes, ResourceType, Subject,
};
use hideeyesaw_vault::{ActorType, ChainEventType};
use rustix::fs::{flock, FlockOperation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Quarantine review status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    /// Awaiting human review.
    Pending,
    /// Accepted after review (requires authorization).
    AcceptedAfterReview,
    /// Rejected; audit retained.
    Rejected,
}

impl ReviewStatus {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AcceptedAfterReview => "accepted_after_review",
            Self::Rejected => "rejected",
        }
    }

    const fn directory(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AcceptedAfterReview => "accepted-after-review",
            Self::Rejected => "rejected",
        }
    }
}

/// Quarantine record metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    /// Schema version.
    pub schema_version: String,
    /// Quarantine id.
    pub quarantine_id: String,
    /// Intake request id.
    pub intake_request_id: String,
    /// Case that authorized the intake; a reviewer must be authorized for the same case.
    pub case_id: String,
    /// Original source reference.
    pub original_source_reference: String,
    /// SHA-256 of the quarantined content.
    pub sha256: String,
    /// Size of the quarantined content.
    pub size_bytes: u64,
    /// Detected type.
    pub detected_type: String,
    /// Quarantine reason.
    pub quarantine_reason: QuarantineReason,
    /// Rule or limit that triggered quarantine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_rule: Option<String>,
    /// Timestamp.
    pub timestamp: DateTime<Utc>,
    /// Actor or job.
    pub actor_id: String,
    /// Directory intake this object was found in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_id: Option<String>,
    /// Review status.
    pub review_status: ReviewStatus,
    /// Content path under the quarantine root.
    pub content_relative_path: String,
    /// Latest custody event id for this object.
    pub audit_event_id: String,
    /// Reviewer, once reviewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_by: Option<String>,
    /// Reviewer's justification, once reviewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_justification: Option<String>,
}

/// Content to place in quarantine.
#[derive(Debug, Clone, Copy)]
pub struct QuarantineRequest<'a> {
    /// Intake request id.
    pub intake_request_id: &'a str,
    /// Authorizing case.
    pub case_id: &'a str,
    /// Acting user or job, and what kind of actor it is.
    pub actor: (ActorType, &'a str),
    /// Where the content came from.
    pub source_reference: &'a str,
    /// Detected media type.
    pub detected_type: &'a str,
    /// Reason.
    pub reason: QuarantineReason,
    /// Rule or limit that triggered quarantine.
    pub triggered_rule: Option<&'a str>,
    /// Parent directory intake, if any.
    pub parent_artifact_id: Option<&'a str>,
    /// Exact content.
    pub content: &'a [u8],
}

/// A review decision's author and grounds. The policy engine decides whether to accept it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewAuthorization {
    /// Case the reviewer is authorized for; must match the quarantined object.
    pub case_id: String,
    /// Reviewer.
    pub actor_id: String,
    /// Approval held for this decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Reason for the decision.
    pub justification: String,
}

/// Quarantine totals and records for operators and the console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineReport {
    /// Schema version.
    pub schema_version: String,
    /// When the report was made.
    pub generated_at: DateTime<Utc>,
    /// Objects awaiting review.
    pub pending_count: u64,
    /// Objects released after review.
    pub accepted_after_review_count: u64,
    /// Objects rejected after review.
    pub rejected_count: u64,
    /// Records the caller may inspect, oldest first.
    pub records: Vec<QuarantineRecord>,
}

/// Quarantine store rooted at a configured directory.
///
/// ```text
/// quarantine/
/// ├── pending/
/// ├── accepted-after-review/
/// ├── rejected/
/// ├── manifests/   one record per object
/// └── audit/       one custody chain per object
/// ```
#[derive(Debug)]
pub struct QuarantineStore {
    root: PathBuf,
}

impl QuarantineStore {
    /// Create store and ensure layout directories exist.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, IntakeError> {
        let root = root.into();
        for sub in [
            "pending",
            "accepted-after-review",
            "rejected",
            "manifests",
            "audit",
        ] {
            fs::create_dir_all(root.join(sub)).map_err(io)?;
        }
        Ok(Self { root })
    }

    /// Store content under `pending/` with its record and first custody event.
    ///
    /// # Errors
    /// Returns persistence errors. Existing objects are never overwritten.
    pub(crate) fn store_pending(
        &self,
        request: &QuarantineRequest<'_>,
    ) -> Result<QuarantineRecord, IntakeError> {
        let quarantine_id = uuid::Uuid::now_v7().to_string();
        let content_relative_path = format!("pending/{quarantine_id}.bin");
        write_new(&self.root.join(&content_relative_path), request.content)?;

        let sha256 = sha256_hex(request.content);
        let mut metadata = Map::new();
        metadata.insert("quarantine_id".into(), quarantine_id.clone().into());
        metadata.insert("intake_request_id".into(), request.intake_request_id.into());
        metadata.insert("sha256".into(), sha256.clone().into());
        if let Some(rule) = request.triggered_rule {
            metadata.insert("triggered_rule".into(), rule.into());
        }
        let audit_event_id = CustodyChain::create(self.chain_path(&quarantine_id))?.append(
            ChainEventType::Quarantined,
            request.actor,
            request.reason.as_str(),
            CustodyDetails {
                source: Some(request.source_reference.into()),
                destination: Some(format!("quarantine://{quarantine_id}")),
                metadata,
            },
        )?;
        let record = QuarantineRecord {
            schema_version: hideeyesaw_domain::SCHEMA_VERSION.to_string(),
            quarantine_id,
            intake_request_id: request.intake_request_id.into(),
            case_id: request.case_id.into(),
            original_source_reference: request.source_reference.into(),
            sha256,
            size_bytes: request.content.len() as u64,
            detected_type: request.detected_type.into(),
            quarantine_reason: request.reason,
            triggered_rule: request.triggered_rule.map(Into::into),
            timestamp: Utc::now(),
            actor_id: request.actor.1.into(),
            parent_artifact_id: request.parent_artifact_id.map(Into::into),
            review_status: ReviewStatus::Pending,
            content_relative_path,
            audit_event_id,
            reviewed_by: None,
            review_justification: None,
        };
        self.write_record(&record)?;
        Ok(record)
    }

    /// Release an object after review. The content moves to `accepted-after-review/`; it is
    /// not trusted evidence until it passes intake again. Needs a second person's approval.
    ///
    /// # Errors
    /// Returns authorization, integrity, or persistence errors.
    pub fn release(
        &self,
        authorization: &AuthorizationServices,
        quarantine_id: &str,
        review: &ReviewAuthorization,
    ) -> Result<QuarantineRecord, IntakeError> {
        self.decide(
            authorization,
            quarantine_id,
            review,
            ReviewStatus::AcceptedAfterReview,
        )
    }

    /// Reject an object after review; its content, record, and custody chain are kept.
    ///
    /// # Errors
    /// Returns authorization, integrity, or persistence errors.
    pub fn reject(
        &self,
        authorization: &AuthorizationServices,
        quarantine_id: &str,
        review: &ReviewAuthorization,
    ) -> Result<QuarantineRecord, IntakeError> {
        self.decide(authorization, quarantine_id, review, ReviewStatus::Rejected)
    }

    fn decide(
        &self,
        authorization: &AuthorizationServices,
        quarantine_id: &str,
        review: &ReviewAuthorization,
        decision: ReviewStatus,
    ) -> Result<QuarantineRecord, IntakeError> {
        let _lock = self.lock()?;
        let caller = Caller {
            actor_id: review.actor_id.clone(),
            approval_id: review.approval_id.clone(),
        };
        let action = if decision == ReviewStatus::AcceptedAfterReview {
            Action::EvidenceRelease
        } else {
            Action::EvidenceReject
        };
        let refuse = |reason| {
            authorization.refuse(
                &caller,
                action.as_str(),
                ResourceType::Evidence.as_str(),
                quarantine_id,
                reason,
                EnforcementPoint::Intake,
            );
        };
        let mut record = self
            .load_record(quarantine_id)
            .inspect_err(|_| refuse(ReasonCode::UnknownResource))?;
        if review.actor_id.trim().is_empty() || review.justification.trim().is_empty() {
            return Err(IntakeError::Unauthorized(
                "review requires an actor and a justification".into(),
            ));
        }
        if review.actor_id.len() > 512 || review.justification.len() > 4_096 {
            return Err(IntakeError::Unauthorized(
                "review actor or justification is too long".into(),
            ));
        }
        if review.case_id != record.case_id {
            refuse(ReasonCode::HorizontalEscalation);
            return Err(IntakeError::Unauthorized(
                "reviewer is not authorized for this object's case".into(),
            ));
        }
        // Once decided nothing changes any more, so asking again only needs read access.
        let pending = record.review_status == ReviewStatus::Pending;
        let reviewer = authorize(
            authorization,
            &caller,
            if pending {
                action
            } else {
                Action::EvidenceInspect
            },
            &record,
            &[format!("justification:{}", review.justification)],
        )?;
        if record.review_status == decision {
            return Ok(record);
        }
        if !pending {
            return Err(IntakeError::Unauthorized(format!(
                "object was already {}",
                record.review_status.as_str()
            )));
        }

        let from = self.root.join(&record.content_relative_path);
        let relative = format!("{}/{quarantine_id}.bin", decision.directory());
        let to = self.root.join(&relative);
        // An interrupted decision may have moved the content already.
        let current = if to.exists() { &to } else { &from };
        if sha256_hex(&fs::read(current).map_err(io)?) != record.sha256 {
            return Err(IntakeError::reject(
                QuarantineReason::IntegrityFailure,
                "quarantined content no longer matches its recorded SHA-256",
            ));
        }
        let mut chain = CustodyChain::open(self.chain_path(quarantine_id))?;
        if !to.exists() {
            fs::rename(&from, &to).map_err(io)?;
        }
        let mut metadata = Map::new();
        metadata.insert("quarantine_id".into(), quarantine_id.into());
        metadata.insert("decision".into(), decision.as_str().into());
        metadata.insert(
            "justification".into(),
            Value::String(review.justification.clone()),
        );
        record.audit_event_id = chain.append(
            if decision == ReviewStatus::AcceptedAfterReview {
                ChainEventType::Released
            } else {
                ChainEventType::Annotated
            },
            (reviewer.subject_type.into(), &reviewer.subject_id),
            decision.as_str(),
            CustodyDetails {
                source: Some(record.content_relative_path.clone()),
                destination: Some(relative.clone()),
                metadata,
            },
        )?;
        record.review_status = decision;
        record.content_relative_path = relative;
        record.reviewed_by = Some(review.actor_id.clone());
        record.review_justification = Some(review.justification.clone());
        self.write_record(&record)?;
        Ok(record)
    }

    /// Load a quarantine record by id.
    fn load_record(&self, quarantine_id: &str) -> Result<QuarantineRecord, IntakeError> {
        let text = fs::read_to_string(self.record_path(quarantine_id)?).map_err(io)?;
        serde_json::from_str(&text)
            .map_err(|err| IntakeError::Persistence(format!("quarantine record: {err}")))
    }

    /// Path of an object's custody chain.
    #[must_use]
    pub fn chain_path(&self, quarantine_id: &str) -> PathBuf {
        self.root
            .join("audit")
            .join(format!("{quarantine_id}.chain.jsonl"))
    }

    /// Summarize the objects the caller may inspect. Unreadable records are an error, not a gap
    /// in the report.
    ///
    /// # Errors
    /// Returns persistence errors, or an authorization error when the caller is unknown or may
    /// inspect nothing here, so that a refusal never looks like an empty quarantine.
    pub fn report(
        &self,
        authorization: &AuthorizationServices,
        caller: impl Into<Caller>,
    ) -> Result<QuarantineReport, IntakeError> {
        let caller = caller.into();
        let action = Action::EvidenceInspect;
        authorization.subject(&caller.actor_id).inspect_err(|_| {
            authorization.refuse(
                &caller,
                action.as_str(),
                ResourceType::Evidence.as_str(),
                "quarantine",
                ReasonCode::UnknownSubject,
                EnforcementPoint::Intake,
            );
        })?;
        let mut records = Vec::new();
        for entry in fs::read_dir(self.root.join("manifests")).map_err(io)? {
            let name = entry.map_err(io)?.file_name();
            let id = name
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .ok_or_else(|| {
                    IntakeError::Persistence("unexpected file in quarantine manifests".into())
                })?;
            records.push(self.load_record(id)?);
        }
        let held = records.len();
        records.retain(|record| {
            let decision = authorization.decide(
                &caller,
                action,
                resource(record),
                &[],
                action.as_str(),
                EnforcementPoint::Intake,
            );
            decision.effect == DecisionEffect::Allow
        });
        if records.is_empty() && held > 0 {
            return Err(IntakeError::Unauthorized(
                "the caller may not inspect any quarantined object".into(),
            ));
        }
        records.sort_by(|a, b| a.quarantine_id.cmp(&b.quarantine_id));
        let count = |status| {
            records
                .iter()
                .filter(|record| record.review_status == status)
                .count() as u64
        };
        Ok(QuarantineReport {
            schema_version: hideeyesaw_domain::SCHEMA_VERSION.to_string(),
            generated_at: Utc::now(),
            pending_count: count(ReviewStatus::Pending),
            accepted_after_review_count: count(ReviewStatus::AcceptedAfterReview),
            rejected_count: count(ReviewStatus::Rejected),
            records,
        })
    }

    fn record_path(&self, quarantine_id: &str) -> Result<PathBuf, IntakeError> {
        let canonical = uuid::Uuid::parse_str(quarantine_id)
            .is_ok_and(|id| id.hyphenated().to_string() == quarantine_id);
        if !canonical {
            return Err(IntakeError::UnsafePath("invalid quarantine id".into()));
        }
        Ok(self
            .root
            .join("manifests")
            .join(format!("{quarantine_id}.json")))
    }

    fn write_record(&self, record: &QuarantineRecord) -> Result<(), IntakeError> {
        let text = hideeyesaw_domain::canonicalize(record)
            .map_err(|err| IntakeError::Persistence(format!("quarantine record: {err}")))?;
        write_atomic(&self.record_path(&record.quarantine_id)?, text.as_bytes())
    }

    /// Serialize review decisions across processes.
    fn lock(&self) -> Result<fs::File, IntakeError> {
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.root.join("review.lock"))
            .map_err(io)?;
        flock(&file, FlockOperation::LockExclusive).map_err(|err| io(err.into()))?;
        Ok(file)
    }
}

fn authorize(
    authorization: &AuthorizationServices,
    caller: &Caller,
    action: Action,
    record: &QuarantineRecord,
    scope: &[String],
) -> Result<Subject, IntakeError> {
    Ok(authorization.authorize(
        caller,
        action,
        resource(record),
        scope,
        action.as_str(),
        EnforcementPoint::Intake,
    )?)
}

/// Released content stays quarantined: it is not evidence until it passes intake again.
fn resource(record: &QuarantineRecord) -> ResourceAttributes {
    let mut resource = ResourceAttributes::new(
        ResourceType::Evidence,
        &record.quarantine_id,
        record.review_status.as_str(),
        record.timestamp,
    )
    .in_case(&record.case_id);
    resource.quarantine_status = Some("quarantined".into());
    resource
        .attributes
        .insert("sha256".into(), record.sha256.clone().into());
    resource
}

/// Write a private file that must not exist yet.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), IntakeError> {
    write_temp(path, bytes)?
        .persist_noclobber(path)
        .map(|_| ())
        .map_err(|err| io(err.error))
}

/// Replace a private file in one step, so readers never see a partial write.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), IntakeError> {
    write_temp(path, bytes)?
        .persist(path)
        .map(|_| ())
        .map_err(|err| io(err.error))
}

fn write_temp(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile, IntakeError> {
    // Kept beside its destination's directory so listings never see it.
    let parent = path
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(io)?;
    file.write_all(bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(io)?;
    Ok(file)
}

fn io(err: std::io::Error) -> IntakeError {
    IntakeError::Persistence(format!("quarantine storage: {err}"))
}
