//! Quarantine workflow — separate from trusted evidence storage.

use crate::custody::{require_uuid, IntakeCustodyLog};
use crate::error::{IntakeError, QuarantineReason};
use crate::hash::sha256_file;
use chrono::{DateTime, Utc};
use hideeyesaw_vault::{ActorType, ChainEventType};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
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
}

/// Quarantine record metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    /// Quarantine id.
    pub quarantine_id: String,
    /// Intake request id.
    pub intake_request_id: String,
    /// Original source reference.
    pub original_source_reference: String,
    /// SHA-256 when safely calculated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Size when safely measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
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
    /// Original artifact relationship.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_artifact_id: Option<String>,
    /// Review status.
    pub review_status: ReviewStatus,
    /// Relative content path under quarantine root (when stored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_relative_path: Option<String>,
    /// Audit event id.
    pub audit_event_id: String,
    /// Extra non-secret metadata.
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

/// Quarantine store rooted at a configured directory.
///
/// Layout:
/// ```text
/// quarantine/
/// ├── pending/
/// ├── accepted-after-review/
/// ├── rejected/
/// ├── manifests/
/// └── audit/
/// ```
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
            fs::create_dir_all(root.join(sub))
                .map_err(|err| IntakeError::Persistence(format!("quarantine mkdir: {err}")))?;
        }
        Ok(Self { root })
    }

    /// Quarantine root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Store quarantined bytes under `pending/` when integrity metadata is available.
    ///
    /// If `sha256` is missing, the input is rejected before storage.
    /// Never overwrites an existing quarantine object (idempotent create).
    ///
    /// # Errors
    /// Returns rejection or persistence errors.
    pub fn store_pending(
        &self,
        intake_request_id: &str,
        source_reference: &str,
        sha256: Option<&str>,
        size_bytes: Option<u64>,
        detected_type: &str,
        reason: QuarantineReason,
        triggered_rule: Option<&str>,
        actor_id: &str,
        original_artifact_id: Option<&str>,
        content: Option<&[u8]>,
    ) -> Result<QuarantineRecord, IntakeError> {
        let Some(digest) = sha256 else {
            return Err(IntakeError::reject(
                QuarantineReason::IntegrityFailure,
                "integrity metadata unavailable; reject before quarantine storage",
            ));
        };
        let quarantine_id = uuid::Uuid::now_v7().to_string();
        let content_name = format!("{quarantine_id}.bin");
        let content_path = self.root.join("pending").join(&content_name);
        if let Some(bytes) = content {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&content_path)
                .map_err(|err| IntakeError::Persistence(format!("quarantine write: {err}")))?;
            file.write_all(bytes)
                .map_err(|err| IntakeError::Persistence(format!("quarantine write: {err}")))?;
        }
        let audit_event_id = uuid::Uuid::now_v7().to_string();
        let record = QuarantineRecord {
            quarantine_id: quarantine_id.clone(),
            intake_request_id: intake_request_id.to_string(),
            original_source_reference: source_reference.to_string(),
            sha256: Some(digest.to_string()),
            size_bytes,
            detected_type: detected_type.to_string(),
            quarantine_reason: reason,
            triggered_rule: triggered_rule.map(str::to_string),
            timestamp: Utc::now(),
            actor_id: actor_id.to_string(),
            original_artifact_id: original_artifact_id.map(str::to_string),
            review_status: ReviewStatus::Pending,
            content_relative_path: content.map(|_| format!("pending/{content_name}")),
            audit_event_id: audit_event_id.clone(),
            metadata: Map::new(),
        };
        self.write_record(&record)?;
        self.append_audit(
            &audit_event_id,
            "quarantined",
            &quarantine_id,
            actor_id,
            reason.as_str(),
        )?;
        Ok(record)
    }

    /// Explicit release from quarantine after authorization.
    ///
    /// # Errors
    /// Fails without actor and justification, for records not pending, and when
    /// the stored content no longer matches its recorded SHA-256.
    pub fn release(
        &self,
        quarantine_id: &str,
        actor_id: &str,
        justification: &str,
    ) -> Result<QuarantineRecord, IntakeError> {
        self.review(
            quarantine_id,
            actor_id,
            justification,
            ReviewStatus::AcceptedAfterReview,
        )
    }

    /// Reject quarantined content; content and audit are retained.
    ///
    /// # Errors
    /// Fails without actor and justification, and for records not pending.
    pub fn reject(
        &self,
        quarantine_id: &str,
        actor_id: &str,
        justification: &str,
    ) -> Result<QuarantineRecord, IntakeError> {
        self.review(
            quarantine_id,
            actor_id,
            justification,
            ReviewStatus::Rejected,
        )
    }

    fn review(
        &self,
        quarantine_id: &str,
        actor_id: &str,
        justification: &str,
        decision: ReviewStatus,
    ) -> Result<QuarantineRecord, IntakeError> {
        if actor_id.trim().is_empty() || justification.trim().is_empty() {
            return Err(IntakeError::Unauthorized(
                "quarantine review requires an actor and a justification".into(),
            ));
        }
        let mut record = self.load_record(quarantine_id)?;
        if record.review_status == decision {
            return Ok(record);
        }
        if record.review_status != ReviewStatus::Pending {
            return Err(IntakeError::Unauthorized(format!(
                "quarantine already reviewed: {}",
                record.review_status.as_str()
            )));
        }
        let (folder, action, event, keys) = if decision == ReviewStatus::AcceptedAfterReview {
            self.verify_content(&record)?;
            (
                "accepted-after-review",
                "released",
                ChainEventType::Released,
                ("release_justification", "released_by"),
            )
        } else {
            (
                "rejected",
                "rejected",
                ChainEventType::Rejected,
                ("reject_justification", "rejected_by"),
            )
        };
        // Opened first: a broken chain must stop the review before content moves.
        let mut custody = IntakeCustodyLog::open(&self.root, &record.intake_request_id)?;

        let name = format!("{quarantine_id}.bin");
        let pending = self.root.join("pending").join(&name);
        let reviewed = self.root.join(folder).join(&name);
        let has_content = record.content_relative_path.is_some();
        if has_content {
            if reviewed.exists() {
                return Err(IntakeError::Persistence(
                    "reviewed quarantine object already exists (no overwrite)".into(),
                ));
            }
            fs::rename(&pending, &reviewed)
                .map_err(|err| IntakeError::Persistence(format!("quarantine move: {err}")))?;
            record.content_relative_path = Some(format!("{folder}/{name}"));
        }
        let recorded = custody.record(
            event,
            (ActorType::Human, actor_id),
            justification,
            Some(&record.original_source_reference),
            Some(&format!("quarantine://{quarantine_id}")),
            Map::from_iter([("quarantine_id".to_string(), json!(quarantine_id))]),
        );
        if let Err(error) = recorded {
            if has_content {
                fs::rename(&reviewed, &pending).map_err(|undo| {
                    IntakeError::Persistence(format!("{error}; content not moved back: {undo}"))
                })?;
            }
            return Err(error);
        }

        record.review_status = decision;
        record.audit_event_id = uuid::Uuid::now_v7().to_string();
        record.metadata.insert(keys.0.into(), json!(justification));
        record.metadata.insert(keys.1.into(), json!(actor_id));
        self.write_record(&record)?;
        self.append_audit(
            &record.audit_event_id,
            action,
            quarantine_id,
            actor_id,
            justification,
        )?;
        Ok(record)
    }

    /// Confirm pending content still matches the digest recorded at intake.
    fn verify_content(&self, record: &QuarantineRecord) -> Result<(), IntakeError> {
        let (Some(_), Some(declared)) = (&record.content_relative_path, &record.sha256) else {
            return Ok(());
        };
        let path = self
            .root
            .join("pending")
            .join(format!("{}.bin", record.quarantine_id));
        let (computed, _) = sha256_file(&path, u64::MAX).map_err(IntakeError::Persistence)?;
        if &computed != declared {
            return Err(IntakeError::HashMismatch {
                declared: declared.clone(),
                computed,
            });
        }
        Ok(())
    }

    /// Load a quarantine record by id.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn load_record(&self, quarantine_id: &str) -> Result<QuarantineRecord, IntakeError> {
        require_uuid(quarantine_id, "quarantine_id")?;
        let path = self
            .root
            .join("manifests")
            .join(format!("{quarantine_id}.json"));
        let text = fs::read_to_string(&path)
            .map_err(|err| IntakeError::Persistence(format!("quarantine load: {err}")))?;
        serde_json::from_str(&text)
            .map_err(|err| IntakeError::Persistence(format!("quarantine parse: {err}")))
    }

    /// List pending quarantine ids (sorted).
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn list_pending(&self) -> Result<Vec<String>, IntakeError> {
        let mut ids = Vec::new();
        let dir = self.root.join("manifests");
        for entry in fs::read_dir(&dir)
            .map_err(|err| IntakeError::Persistence(format!("quarantine list: {err}")))?
        {
            let entry =
                entry.map_err(|err| IntakeError::Persistence(format!("quarantine list: {err}")))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            // Intake manifests share this folder as `<intake_request_id>.intake.json`.
            if id.ends_with(".intake") {
                continue;
            }
            if self.load_record(id)?.review_status == ReviewStatus::Pending {
                ids.push(id.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn write_record(&self, record: &QuarantineRecord) -> Result<(), IntakeError> {
        let path = self
            .root
            .join("manifests")
            .join(format!("{}.json", record.quarantine_id));
        let value = hideeyesaw_domain::sort_value(
            serde_json::to_value(record)
                .map_err(|err| IntakeError::Persistence(format!("quarantine serialize: {err}")))?,
        );
        let text = hideeyesaw_domain::canonicalize(&value)
            .map_err(|err| IntakeError::Persistence(format!("quarantine canonicalize: {err}")))?;
        // Subsequent status updates overwrite the same id only (never a different object).
        fs::write(&path, text)
            .map_err(|err| IntakeError::Persistence(format!("quarantine manifest write: {err}")))
    }

    fn append_audit(
        &self,
        event_id: &str,
        action: &str,
        quarantine_id: &str,
        actor_id: &str,
        detail: &str,
    ) -> Result<(), IntakeError> {
        let path = self.root.join("audit").join(format!("{event_id}.json"));
        if path.exists() {
            return Ok(());
        }
        let doc = json!({
            "schema_version": hideeyesaw_domain::SCHEMA_VERSION,
            "event_id": event_id,
            "action": action,
            "quarantine_id": quarantine_id,
            "actor_id": actor_id,
            "detail": detail,
            "timestamp": Utc::now().to_rfc3339(),
        });
        let text = hideeyesaw_domain::canonicalize(&hideeyesaw_domain::sort_value(doc))
            .map_err(|err| IntakeError::Persistence(format!("audit canonicalize: {err}")))?;
        fs::write(&path, text)
            .map_err(|err| IntakeError::Persistence(format!("audit write: {err}")))
    }
}
