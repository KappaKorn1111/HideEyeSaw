//! Shared intake request/result and media-type types.

use crate::error::QuarantineReason;
use crate::lifecycle::IntakeState;
use chrono::{DateTime, Utc};
use hideeyesaw_policy::Caller;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Source kind for an intake request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    /// Single file path.
    File,
    /// ZIP archive path.
    Archive,
    /// Directory tree.
    Directory,
    /// Inline bytes (tests / small synthetic fixtures only).
    Bytes,
}

impl SourceType {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Archive => "archive",
            Self::Directory => "directory",
            Self::Bytes => "bytes",
        }
    }
}

/// Detected / declared media classification for routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedFormat {
    /// Windows EVTX.
    Evtx,
    /// JSON.
    Json,
    /// XML.
    Xml,
    /// ZIP archive.
    Zip,
    /// CSV.
    Csv,
    /// Directory tree (logical).
    Directory,
    /// Unsupported / unknown binary or text.
    Unknown,
}

impl DetectedFormat {
    /// Stable media type label.
    #[must_use]
    pub const fn media_type(self) -> &'static str {
        match self {
            Self::Evtx => "application/x-ms-evtx",
            Self::Json => "application/json",
            Self::Xml => "application/xml",
            Self::Zip => "application/zip",
            Self::Csv => "text/csv",
            Self::Directory => "inode/directory",
            Self::Unknown => "application/octet-stream",
        }
    }

    /// Parser name used in manifests.
    #[must_use]
    pub const fn parser_name(self) -> &'static str {
        match self {
            Self::Evtx => "hideeyesaw-evtx",
            Self::Json => "hideeyesaw-json",
            Self::Xml => "hideeyesaw-xml",
            Self::Zip => "hideeyesaw-zip",
            Self::Csv => "hideeyesaw-csv",
            Self::Directory => "hideeyesaw-directory",
            Self::Unknown => "none",
        }
    }
}

/// Validation outcome for an intake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    /// Passed validation.
    Passed,
    /// Passed with warnings.
    PassedWithWarnings,
    /// Failed validation (rejected or quarantined).
    Failed,
    /// Not yet validated.
    Pending,
}

/// Quarantine visibility status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    /// Not quarantined.
    None,
    /// Pending review.
    Pending,
    /// Accepted after explicit review.
    AcceptedAfterReview,
    /// Rejected after review.
    Rejected,
}

/// Integrity status for intake manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    /// Digest calculated and consistent.
    Verified,
    /// Digest calculated only.
    Calculated,
    /// Integrity failed.
    Failed,
    /// Not calculated safely.
    Missing,
}

/// How a field value was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueOrigin {
    /// Observed from content.
    Observed,
    /// Supplied by caller.
    Supplied,
    /// Inferred by HideEyeSaw (must be marked).
    Inferred,
    /// Explicitly unknown — never invented.
    Unknown,
}

/// Authorization scope for intake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationScope {
    /// Case or engagement id.
    pub case_id: String,
    /// Actor performing intake.
    pub actor_id: String,
    /// Approval held for this intake, when a policy required one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Root that every filesystem source must lie under. Required unless content is inline.
    #[serde(default)]
    pub authorized_root: Option<String>,
    /// Whether encrypted archives are explicitly authorized.
    #[serde(default)]
    pub allow_encrypted_archives: bool,
}

impl AuthorizationScope {
    /// Who is asking, for the policy engine.
    #[must_use]
    pub fn caller(&self) -> Caller {
        Caller {
            actor_id: self.actor_id.clone(),
            approval_id: self.approval_id.clone(),
        }
    }

    /// Validate non-empty required fields.
    ///
    /// # Errors
    /// Returns a message when invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.case_id.trim().is_empty() {
            return Err("case_id required".into());
        }
        if self.actor_id.trim().is_empty() {
            return Err("actor_id required".into());
        }
        Ok(())
    }
}

/// Intake request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeRequest {
    /// Source type.
    pub source_type: SourceType,
    /// Filesystem path or logical reference.
    pub source_reference: String,
    /// Optional inline bytes for synthetic fixtures (never malware).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_utf8: Option<String>,
    /// Declared filename.
    pub declared_filename: String,
    /// Declared media type (may be empty / unknown).
    #[serde(default)]
    pub declared_media_type: Option<String>,
    /// Authorization scope.
    pub authorization: AuthorizationScope,
    /// Optional acquisition timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquired_at: Option<DateTime<Utc>>,
    /// Collection method label.
    pub collection_method: String,
    /// Optional notes (non-secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Structured intake result returned by every operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeResult {
    /// Schema version.
    pub schema_version: String,
    /// Intake request id (UUIDv7).
    pub intake_request_id: String,
    /// Artifact id, only when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// Source reference as requested.
    pub source_reference: String,
    /// Source type.
    pub source_type: SourceType,
    /// Detected media type.
    pub detected_media_type: String,
    /// Declared media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_media_type: Option<String>,
    /// Measured size.
    pub measured_size: u64,
    /// SHA-256 when safely calculated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Intake timestamp.
    pub intake_timestamp: DateTime<Utc>,
    /// Parser used.
    pub parser_used: String,
    /// Validation status.
    pub validation_status: ValidationStatus,
    /// Quarantine status.
    pub quarantine_status: QuarantineStatus,
    /// Final lifecycle state.
    pub lifecycle_state: IntakeState,
    /// Warnings (never silently discarded).
    pub warnings: Vec<String>,
    /// Errors (never silently discarded).
    pub errors: Vec<String>,
    /// Quarantine reason when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<QuarantineReason>,
    /// Limit/rule that triggered quarantine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_limit: Option<String>,
    /// Provenance object (domain-aligned subset).
    pub provenance: Map<String, Value>,
    /// Manifest id / reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_reference: Option<String>,
    /// Chain-of-custody reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_of_custody_reference: Option<String>,
    /// Quarantine id, only when content was quarantined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
}

/// Parser version string embedded in manifests.
pub const PARSER_VERSION: &str = "0.1.0";
