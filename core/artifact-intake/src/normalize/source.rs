//! Source-preservation contract for normalized EVTX events.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::types::OffsetStatus;

/// How a source reference was formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    /// Byte offset into the source artifact.
    ByteOffset,
    /// Deterministic non-byte fallback (artifact, channel, record id, sequence, hash).
    NonByteFallback,
}

/// Traceability of a source reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceStatus {
    /// Fully traceable.
    Valid,
    /// Missing optional location fields.
    Incomplete,
    /// Source location unavailable.
    Unavailable,
    /// Reference failed validation.
    Invalid,
    /// Cannot verify against the source artifact.
    Unverifiable,
}

/// Source-preservation object required on every normalized event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReference {
    /// Schema contract version.
    pub schema_version: String,
    /// Source artifact id.
    pub source_artifact_id: String,
    /// SHA-256 of the source EVTX artifact.
    pub source_sha256: String,
    /// Source channel when available.
    pub source_channel: Option<String>,
    /// Record id when available (scoped to artifact/channel; not globally unique).
    pub record_id: Option<String>,
    /// Byte offset when available.
    pub source_offset: Option<u64>,
    /// Byte length when available.
    pub source_length: Option<u64>,
    /// Raw-record SHA-256 when available.
    pub raw_record_hash: Option<String>,
    /// Offset status.
    pub offset_status: OffsetStatus,
    /// Reference status.
    pub reference_status: ReferenceStatus,
    /// Parser version that produced the reference.
    pub parser_version: String,
    /// Normalization version.
    pub normalization_version: String,
    /// Why an offset is unavailable or invalid.
    pub offset_unavailable_reason: Option<String>,
    /// Byte vs non-byte reference kind.
    pub reference_kind: ReferenceKind,
    /// Parser sequence used in non-byte fallbacks.
    pub parser_sequence: u64,
}

/// Validation failures for source references / normalized records.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SourceValidationError {
    /// Missing source artifact id.
    #[error("missing source_artifact_id")]
    MissingArtifactId,
    /// Invalid source artifact reference (empty sha / malformed).
    #[error("invalid source artifact reference: {0}")]
    InvalidArtifactReference(String),
    /// Event ID missing when the source provided one.
    #[error("missing event_id that the source provided")]
    MissingEventId,
    /// Record ID missing when the source provided one.
    #[error("missing record_id that the source provided")]
    MissingRecordId,
    /// Negative or otherwise invalid offset.
    #[error("invalid source offset")]
    InvalidOffset,
    /// Offset beyond the source artifact size.
    #[error("source offset beyond artifact")]
    OffsetBeyondArtifact,
    /// Invalid source length.
    #[error("invalid source length")]
    InvalidLength,
    /// Missing parser version.
    #[error("missing parser_version")]
    MissingParserVersion,
    /// Missing normalization version.
    #[error("missing normalization_version")]
    MissingNormalizationVersion,
}

/// Validate a source reference against the artifact size when known.
///
/// # Errors
/// Returns [`SourceValidationError`] when the reference is incomplete or invalid.
pub fn validate_source_reference(
    reference: &SourceReference,
    artifact_size: Option<u64>,
) -> Result<(), SourceValidationError> {
    if reference.source_artifact_id.trim().is_empty() {
        return Err(SourceValidationError::MissingArtifactId);
    }
    if reference.source_sha256.len() != 64
        || !reference
            .source_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(SourceValidationError::InvalidArtifactReference(
            "source_sha256 must be lowercase hex SHA-256".into(),
        ));
    }
    if reference.parser_version.trim().is_empty() {
        return Err(SourceValidationError::MissingParserVersion);
    }
    if reference.normalization_version.trim().is_empty() {
        return Err(SourceValidationError::MissingNormalizationVersion);
    }
    if let Some(length) = reference.source_length {
        if length == 0 {
            return Err(SourceValidationError::InvalidLength);
        }
    }
    match (reference.offset_status, reference.source_offset) {
        (
            OffsetStatus::Exact | OffsetStatus::Calculated | OffsetStatus::Approximate,
            Some(offset),
        ) => {
            if let Some(size) = artifact_size {
                if offset >= size {
                    return Err(SourceValidationError::OffsetBeyondArtifact);
                }
                if let Some(length) = reference.source_length {
                    if offset.saturating_add(length) > size {
                        return Err(SourceValidationError::OffsetBeyondArtifact);
                    }
                }
            }
        }
        (OffsetStatus::Exact | OffsetStatus::Calculated, None) => {
            return Err(SourceValidationError::InvalidOffset);
        }
        (OffsetStatus::Invalid, _) => return Err(SourceValidationError::InvalidOffset),
        (OffsetStatus::Unavailable | OffsetStatus::Approximate, None) => {}
        (OffsetStatus::Unavailable, Some(_)) => {
            // An offset marked unavailable must not carry a fabricated numeric offset.
            return Err(SourceValidationError::InvalidOffset);
        }
    }
    if reference.reference_status == ReferenceStatus::Valid
        && (reference.source_offset.is_none() && reference.raw_record_hash.is_none())
    {
        return Err(SourceValidationError::InvalidArtifactReference(
            "valid reference requires offset or raw_record_hash".into(),
        ));
    }
    Ok(())
}

impl SourceReference {
    /// Build a byte-offset reference when framing exposes an exact range.
    #[must_use]
    pub fn exact_offset(
        source_artifact_id: impl Into<String>,
        source_sha256: impl Into<String>,
        source_channel: Option<String>,
        record_id: Option<String>,
        source_offset: u64,
        source_length: u64,
        raw_record_hash: Option<String>,
        parser_version: impl Into<String>,
        normalization_version: impl Into<String>,
        parser_sequence: u64,
    ) -> Self {
        Self {
            schema_version: crate::normalize::identity::SCHEMA_VERSION.into(),
            source_artifact_id: source_artifact_id.into(),
            source_sha256: source_sha256.into(),
            source_channel,
            record_id,
            source_offset: Some(source_offset),
            source_length: Some(source_length),
            raw_record_hash,
            offset_status: OffsetStatus::Exact,
            reference_status: ReferenceStatus::Valid,
            parser_version: parser_version.into(),
            normalization_version: normalization_version.into(),
            offset_unavailable_reason: None,
            reference_kind: ReferenceKind::ByteOffset,
            parser_sequence,
        }
    }

    /// Deterministic non-byte fallback when byte offsets are unavailable.
    #[must_use]
    pub fn non_byte_fallback(
        source_artifact_id: impl Into<String>,
        source_sha256: impl Into<String>,
        source_channel: Option<String>,
        record_id: Option<String>,
        raw_record_hash: Option<String>,
        parser_version: impl Into<String>,
        normalization_version: impl Into<String>,
        parser_sequence: u64,
        reason: impl Into<String>,
    ) -> Self {
        let has_hash = raw_record_hash.is_some();
        Self {
            schema_version: crate::normalize::identity::SCHEMA_VERSION.into(),
            source_artifact_id: source_artifact_id.into(),
            source_sha256: source_sha256.into(),
            source_channel,
            record_id,
            source_offset: None,
            source_length: None,
            raw_record_hash,
            offset_status: OffsetStatus::Unavailable,
            reference_status: if has_hash {
                ReferenceStatus::Incomplete
            } else {
                ReferenceStatus::Unavailable
            },
            parser_version: parser_version.into(),
            normalization_version: normalization_version.into(),
            offset_unavailable_reason: Some(reason.into()),
            reference_kind: ReferenceKind::NonByteFallback,
            parser_sequence,
        }
    }

    /// Stable raw-record reference string for forensic review.
    #[must_use]
    pub fn raw_record_reference_string(&self) -> String {
        match self.reference_kind {
            ReferenceKind::ByteOffset => format!(
                "artifact={};sha256={};offset={};length={};record_id={};seq={}",
                self.source_artifact_id,
                self.source_sha256,
                self.source_offset
                    .map_or_else(|| "null".into(), |v| v.to_string()),
                self.source_length
                    .map_or_else(|| "null".into(), |v| v.to_string()),
                self.record_id.as_deref().unwrap_or("null"),
                self.parser_sequence
            ),
            ReferenceKind::NonByteFallback => format!(
                "non_byte:artifact={};channel={};record_id={};seq={};raw_hash={};reason={}",
                self.source_artifact_id,
                self.source_channel.as_deref().unwrap_or("null"),
                self.record_id.as_deref().unwrap_or("null"),
                self.parser_sequence,
                self.raw_record_hash.as_deref().unwrap_or("null"),
                self.offset_unavailable_reason
                    .as_deref()
                    .unwrap_or("unavailable")
            ),
        }
    }
}
