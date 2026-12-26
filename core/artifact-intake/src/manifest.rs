//! Normalized intake manifests with deterministic field ordering.

use crate::error::{IntakeError, QuarantineReason};
use crate::types::{
    DetectedFormat, IntegrityStatus, QuarantineStatus, ValidationStatus, ValueOrigin,
    PARSER_VERSION,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Manifest kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestKind {
    /// Generic single file.
    SingleFile,
    /// EVTX file.
    EvtxFile,
    /// JSON file.
    JsonFile,
    /// XML file.
    XmlFile,
    /// CSV file.
    CsvFile,
    /// ZIP archive.
    ZipArchive,
    /// Directory tree.
    DirectoryTree,
    /// Quarantined input.
    QuarantinedInput,
    /// Rejected input.
    RejectedInput,
}

impl ManifestKind {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleFile => "single_file",
            Self::EvtxFile => "evtx_file",
            Self::JsonFile => "json_file",
            Self::XmlFile => "xml_file",
            Self::CsvFile => "csv_file",
            Self::ZipArchive => "zip_archive",
            Self::DirectoryTree => "directory_tree",
            Self::QuarantinedInput => "quarantined_input",
            Self::RejectedInput => "rejected_input",
        }
    }

    /// Map from detected format for accepted content.
    #[must_use]
    pub const fn from_format(format: DetectedFormat) -> Self {
        match format {
            DetectedFormat::Evtx => Self::EvtxFile,
            DetectedFormat::Json => Self::JsonFile,
            DetectedFormat::Xml => Self::XmlFile,
            DetectedFormat::Csv => Self::CsvFile,
            DetectedFormat::Zip => Self::ZipArchive,
            DetectedFormat::Directory => Self::DirectoryTree,
            DetectedFormat::Unknown => Self::SingleFile,
        }
    }
}

/// ZIP / directory child entry within a parent manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestChildEntry {
    /// Parent artifact id when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_id: Option<String>,
    /// Declared member path.
    pub member_path: String,
    /// Normalized member path.
    pub normalized_member_path: String,
    /// Declared member size.
    pub declared_member_size: u64,
    /// Measured member size.
    pub measured_member_size: u64,
    /// Compressed size (ZIP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
    /// Compression method.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_method: Option<String>,
    /// Member SHA-256 when safely calculated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_sha256: Option<String>,
    /// Entry type (file/dir/symlink/...).
    pub entry_type: String,
    /// Validation status.
    pub validation_status: ValidationStatus,
    /// Quarantine status.
    pub quarantine_status: QuarantineStatus,
    /// Detected media type, for directory children whose content was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_media_type: Option<String>,
    /// Vault artifact id, for accepted directory children.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// The child's own manifest, for accepted directory children.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_reference: Option<String>,
    /// Quarantine id, when the child was quarantined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
    /// Why the child was quarantined or rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<QuarantineReason>,
    /// Limit or rule that triggered quarantine or rejection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_limit: Option<String>,
    /// Warnings.
    pub warnings: Vec<String>,
}

impl ManifestChildEntry {
    /// Start a pending entry.
    #[must_use]
    pub fn new(member_path: String, normalized_member_path: String, entry_type: &str) -> Self {
        Self {
            parent_artifact_id: None,
            member_path,
            normalized_member_path,
            declared_member_size: 0,
            measured_member_size: 0,
            compressed_size: None,
            compression_method: None,
            member_sha256: None,
            entry_type: entry_type.to_string(),
            validation_status: ValidationStatus::Pending,
            quarantine_status: QuarantineStatus::None,
            detected_media_type: None,
            artifact_id: None,
            manifest_reference: None,
            quarantine_id: None,
            quarantine_reason: None,
            triggered_limit: None,
            warnings: Vec::new(),
        }
    }

    /// Approximate retained size, for memory accounting.
    #[must_use]
    pub fn cost(&self) -> u64 {
        let text = self.member_path.len()
            + self.normalized_member_path.len()
            + self.warnings.iter().map(String::len).sum::<usize>();
        (std::mem::size_of::<Self>() + 256 + text) as u64
    }
}

/// Normalized intake manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeManifest {
    /// Manifest id.
    pub manifest_id: String,
    /// Schema version.
    pub schema_version: String,
    /// Intake request id.
    pub intake_request_id: String,
    /// Artifact id when accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
    /// Parent artifact id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_id: Option<String>,
    /// Source reference.
    pub source_reference: String,
    /// Source type string.
    pub source_type: String,
    /// Authorization scope summary.
    pub authorization_scope: String,
    /// Declared filename.
    pub declared_filename: String,
    /// Normalized relative path.
    pub normalized_relative_path: String,
    /// Declared media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_media_type: Option<String>,
    /// Detected media type.
    pub detected_media_type: String,
    /// Artifact / manifest kind.
    pub artifact_type: String,
    /// Manifest kind.
    pub manifest_kind: ManifestKind,
    /// Size bytes.
    pub size_bytes: u64,
    /// SHA-256 when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Acquired at when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquired_at: Option<DateTime<Utc>>,
    /// Whether acquired_at was inferred (must never invent).
    pub acquired_at_origin: ValueOrigin,
    /// Imported at.
    pub imported_at: DateTime<Utc>,
    /// Parser name.
    pub parser_name: String,
    /// Parser version.
    pub parser_version: String,
    /// Validation status.
    pub validation_status: ValidationStatus,
    /// Quarantine status.
    pub quarantine_status: QuarantineStatus,
    /// Integrity status.
    pub integrity_status: IntegrityStatus,
    /// Quarantine reason when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<QuarantineReason>,
    /// Warnings.
    pub warnings: Vec<String>,
    /// Errors.
    pub errors: Vec<String>,
    /// Child entries (bounded).
    pub child_entries: Vec<ManifestChildEntry>,
    /// Provenance map.
    pub provenance: Map<String, Value>,
    /// Chain-of-custody reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_of_custody_reference: Option<String>,
    /// Format-specific metadata (non-secret).
    #[serde(default)]
    pub format_metadata: Map<String, Value>,
    /// Created at.
    pub created_at: DateTime<Utc>,
}

impl IntakeManifest {
    /// Serialize with deterministic key ordering via domain canonicalization helpers.
    ///
    /// # Errors
    /// Returns serialization errors.
    pub fn to_canonical_value(&self) -> Result<Value, String> {
        let value =
            serde_json::to_value(self).map_err(|err| format!("manifest serialize: {err}"))?;
        Ok(hideeyesaw_domain::sort_value(value))
    }

    /// Canonical JSON string.
    ///
    /// # Errors
    /// Returns serialization errors.
    pub fn to_canonical_json(&self) -> Result<String, String> {
        let value = self.to_canonical_value()?;
        hideeyesaw_domain::canonicalize(&value).map_err(|err| err.to_string())
    }
}

/// Builder for incremental / bounded manifest generation.
#[derive(Debug)]
pub struct ManifestBuilder {
    manifest: IntakeManifest,
    max_children: u32,
}

impl ManifestBuilder {
    /// Start a new builder.
    #[must_use]
    pub const fn new(manifest: IntakeManifest, max_children: u32) -> Self {
        Self {
            manifest,
            max_children,
        }
    }

    /// Add a child entry.
    ///
    /// # Errors
    /// Returns `entry_limit_exceeded` past the limit; a manifest is never truncated.
    pub fn push_child(&mut self, child: ManifestChildEntry) -> Result<(), IntakeError> {
        if self.manifest.child_entries.len() >= self.max_children as usize {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                "manifest exceeds max_manifest_entry_count",
                "max_manifest_entry_count",
            ));
        }
        self.manifest.child_entries.push(child);
        Ok(())
    }

    /// Finish with children sorted by normalized path.
    #[must_use]
    pub fn finish(mut self) -> IntakeManifest {
        self.manifest
            .child_entries
            .sort_by(|a, b| a.normalized_member_path.cmp(&b.normalized_member_path));
        self.manifest
    }
}

/// Helper to seed a base manifest skeleton.
#[must_use]
pub fn base_manifest(
    intake_request_id: &str,
    source_reference: &str,
    source_type: &str,
    authorization_scope: &str,
    declared_filename: &str,
    normalized_relative_path: &str,
    detected: DetectedFormat,
    declared_media_type: Option<String>,
    size_bytes: u64,
    sha256: Option<String>,
    acquired_at: Option<DateTime<Utc>>,
    provenance: Map<String, Value>,
    kind: ManifestKind,
) -> IntakeManifest {
    let now = Utc::now();
    let acquired_at_origin = if acquired_at.is_some() {
        ValueOrigin::Supplied
    } else {
        ValueOrigin::Unknown
    };
    IntakeManifest {
        manifest_id: uuid::Uuid::now_v7().to_string(),
        schema_version: hideeyesaw_domain::SCHEMA_VERSION.to_string(),
        intake_request_id: intake_request_id.to_string(),
        artifact_id: None,
        parent_artifact_id: None,
        source_reference: source_reference.to_string(),
        source_type: source_type.to_string(),
        authorization_scope: authorization_scope.to_string(),
        declared_filename: declared_filename.to_string(),
        normalized_relative_path: normalized_relative_path.to_string(),
        declared_media_type,
        detected_media_type: detected.media_type().to_string(),
        artifact_type: kind.as_str().to_string(),
        manifest_kind: kind,
        size_bytes,
        sha256: sha256.clone(),
        acquired_at,
        acquired_at_origin,
        imported_at: now,
        parser_name: detected.parser_name().to_string(),
        parser_version: PARSER_VERSION.to_string(),
        validation_status: ValidationStatus::Pending,
        quarantine_status: QuarantineStatus::None,
        integrity_status: if sha256.is_some() {
            IntegrityStatus::Calculated
        } else {
            IntegrityStatus::Missing
        },
        quarantine_reason: None,
        warnings: Vec::new(),
        errors: Vec::new(),
        child_entries: Vec::new(),
        provenance,
        chain_of_custody_reference: None,
        format_metadata: Map::new(),
        created_at: now,
    }
}

/// Mark inferred fields explicitly in format metadata.
pub fn mark_inferred(meta: &mut Map<String, Value>, field: &str) {
    let key = "inferred_fields";
    let list = meta.entry(key.to_string()).or_insert_with(|| json!([]));
    if let Value::Array(arr) = list {
        arr.push(Value::String(field.to_string()));
    }
}
