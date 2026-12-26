//! Quarantine workflow — separate from trusted evidence storage.

use crate::error::{IntakeError, QuarantineReason};
use chrono::{DateTime, Utc};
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
        if content_path.exists() {
            return Err(IntakeError::Persistence(
                "quarantine object already exists (no overwrite)".into(),
            ));
        }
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
            content_relative_path: Some(format!("pending/{content_name}")),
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
    /// Returns persistence or validation errors.
    pub fn release(
        &self,
        quarantine_id: &str,
        actor_id: &str,
        justification: &str,
    ) -> Result<QuarantineRecord, IntakeError> {
        if justification.trim().is_empty() {
            return Err(IntakeError::Unauthorized(
                "release requires non-empty justification".into(),
            ));
        }
        let mut record = self.load_record(quarantine_id)?;
        if record.review_status == ReviewStatus::AcceptedAfterReview {
            // Idempotent success.
            return Ok(record);
        }
        if record.review_status != ReviewStatus::Pending {
            return Err(IntakeError::Unauthorized(format!(
                "cannot release quarantine in status {}",
                record.review_status.as_str()
            )));
        }
        if let Some(rel) = &record.content_relative_path {
            let src = self.root.join(rel);
            let dest_name = format!("{quarantine_id}.bin");
            let dest = self.root.join("accepted-after-review").join(&dest_name);
            if src.exists() && !dest.exists() {
                fs::rename(&src, &dest).map_err(|err| {
                    IntakeError::Persistence(format!("quarantine release move: {err}"))
                })?;
                record.content_relative_path = Some(format!("accepted-after-review/{dest_name}"));
            }
        }
        record.review_status = ReviewStatus::AcceptedAfterReview;
        record.metadata.insert(
            "release_justification".into(),
            Value::String(justification.to_string()),
        );
        record
            .metadata
            .insert("released_by".into(), Value::String(actor_id.to_string()));
        self.write_record(&record)?;
        let audit_id = uuid::Uuid::now_v7().to_string();
        self.append_audit(
            &audit_id,
            "released",
            quarantine_id,
            actor_id,
            justification,
        )?;
        let _ = crate::custody::record_standalone_custody(
            &self.root,
            "released",
            &record.intake_request_id,
            actor_id,
            justification,
            Some(&record.original_source_reference),
            Some(&format!("quarantine://{quarantine_id}")),
            {
                let mut m = Map::new();
                m.insert(
                    "quarantine_id".into(),
                    Value::String(quarantine_id.to_string()),
                );
                m
            },
        )?;
        record.audit_event_id = audit_id;
        Ok(record)
    }

    /// Reject quarantined content; retain audit.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn reject(
        &self,
        quarantine_id: &str,
        actor_id: &str,
        justification: &str,
    ) -> Result<QuarantineRecord, IntakeError> {
        let mut record = self.load_record(quarantine_id)?;
        if record.review_status == ReviewStatus::Rejected {
            return Ok(record);
        }
        if let Some(rel) = &record.content_relative_path {
            let src = self.root.join(rel);
            let dest_name = format!("{quarantine_id}.bin");
            let dest = self.root.join("rejected").join(&dest_name);
            if src.exists() && !dest.exists() {
                fs::rename(&src, &dest).map_err(|err| {
                    IntakeError::Persistence(format!("quarantine reject move: {err}"))
                })?;
                record.content_relative_path = Some(format!("rejected/{dest_name}"));
            }
        }
        record.review_status = ReviewStatus::Rejected;
        record.metadata.insert(
            "reject_justification".into(),
            Value::String(justification.to_string()),
        );
        self.write_record(&record)?;
        let audit_id = uuid::Uuid::now_v7().to_string();
        self.append_audit(
            &audit_id,
            "rejected",
            quarantine_id,
            actor_id,
            justification,
        )?;
        let _ = crate::custody::record_standalone_custody(
            &self.root,
            "rejected",
            &record.intake_request_id,
            actor_id,
            justification,
            Some(&record.original_source_reference),
            Some(&format!("quarantine://{quarantine_id}")),
            {
                let mut m = Map::new();
                m.insert(
                    "quarantine_id".into(),
                    Value::String(quarantine_id.to_string()),
                );
                m
            },
        )?;
        record.audit_event_id = audit_id;
        Ok(record)
    }

    /// Load a quarantine record by id.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn load_record(&self, quarantine_id: &str) -> Result<QuarantineRecord, IntakeError> {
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
            if let Some(id) = name.strip_suffix(".json") {
                if let Ok(rec) = self.load_record(id) {
                    if rec.review_status == ReviewStatus::Pending {
                        ids.push(id.to_string());
                    }
                }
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
