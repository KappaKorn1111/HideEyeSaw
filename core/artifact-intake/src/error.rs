//! Intake error types with structured quarantine classifications.

use hideeyesaw_policy::AuthError;
use thiserror::Error;

/// Structured quarantine / rejection reasons required by the intake Fortress contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    /// Media type is not a supported intake format.
    UnsupportedType,
    /// Generic malformed input.
    MalformedInput,
    /// JSON failed structural validation.
    MalformedJson,
    /// XML failed structural validation.
    MalformedXml,
    /// CSV failed structural validation.
    MalformedCsv,
    /// EVTX failed structural validation.
    MalformedEvtx,
    /// ZIP failed structural validation.
    MalformedZip,
    /// Encoding is invalid or unsupported.
    InvalidEncoding,
    /// SHA-256 could not be calculated safely.
    HashFailure,
    /// A configured size limit was exceeded.
    SizeLimitExceeded,
    /// An entry-count limit was exceeded.
    EntryLimitExceeded,
    /// Recursion depth exceeded.
    RecursionLimitExceeded,
    /// Memory usage exceeded the configured ceiling.
    MemoryLimitExceeded,
    /// Processing time exceeded the configured timeout.
    ProcessingTimeout,
    /// Path traversal or escape detected.
    PathTraversal,
    /// Unsafe symlink encountered.
    UnsafeSymlink,
    /// Device or special filesystem entry.
    SpecialFile,
    /// XML external reference rejected.
    UnsafeExternalReference,
    /// XML external entity policy violation.
    ExternalEntityPolicyViolation,
    /// XML external DTD policy violation.
    ExternalDtdPolicyViolation,
    /// Encrypted ZIP without explicit authorization.
    EncryptedArchive,
    /// Compression bomb / suspicious expansion.
    CompressionBomb,
    /// Declared type does not match detected type.
    TypeMismatch,
    /// Suspicious structural pattern.
    SuspiciousStructure,
    /// Source outside authorization scope.
    UnauthorizedSource,
    /// Required provenance missing.
    MissingProvenance,
    /// Integrity metadata failure.
    IntegrityFailure,
    /// Parser failed safely.
    ParserFailure,
}

impl QuarantineReason {
    /// Wire / schema string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedType => "unsupported_type",
            Self::MalformedInput => "malformed_input",
            Self::MalformedJson => "malformed_json",
            Self::MalformedXml => "malformed_xml",
            Self::MalformedCsv => "malformed_csv",
            Self::MalformedEvtx => "malformed_evtx",
            Self::MalformedZip => "malformed_zip",
            Self::InvalidEncoding => "invalid_encoding",
            Self::HashFailure => "hash_failure",
            Self::SizeLimitExceeded => "size_limit_exceeded",
            Self::EntryLimitExceeded => "entry_limit_exceeded",
            Self::RecursionLimitExceeded => "recursion_limit_exceeded",
            Self::MemoryLimitExceeded => "memory_limit_exceeded",
            Self::ProcessingTimeout => "processing_timeout",
            Self::PathTraversal => "path_traversal",
            Self::UnsafeSymlink => "unsafe_symlink",
            Self::SpecialFile => "special_file",
            Self::UnsafeExternalReference => "unsafe_external_reference",
            Self::ExternalEntityPolicyViolation => "external_entity_policy_violation",
            Self::ExternalDtdPolicyViolation => "external_dtd_policy_violation",
            Self::EncryptedArchive => "encrypted_archive",
            Self::CompressionBomb => "compression_bomb",
            Self::TypeMismatch => "type_mismatch",
            Self::SuspiciousStructure => "suspicious_structure",
            Self::UnauthorizedSource => "unauthorized_source",
            Self::MissingProvenance => "missing_provenance",
            Self::IntegrityFailure => "integrity_failure",
            Self::ParserFailure => "parser_failure",
        }
    }
}

impl std::fmt::Display for QuarantineReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Distinct XML policy classifications (not all map to malformed_xml).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XmlPolicyClass {
    /// Structurally malformed XML.
    MalformedXml,
    /// Unsafe external reference (URL/schema fetch).
    UnsafeExternalReference,
    /// External entity expansion policy violation.
    ExternalEntityPolicyViolation,
    /// External DTD retrieval policy violation.
    ExternalDtdPolicyViolation,
    /// Parser resource limit hit.
    ParserResourceLimit,
}

impl XmlPolicyClass {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedXml => "malformed_xml",
            Self::UnsafeExternalReference => "unsafe_external_reference",
            Self::ExternalEntityPolicyViolation => "external_entity_policy_violation",
            Self::ExternalDtdPolicyViolation => "external_dtd_policy_violation",
            Self::ParserResourceLimit => "parser_resource_limit",
        }
    }

    /// Map to a quarantine reason.
    #[must_use]
    pub const fn to_reason(self) -> QuarantineReason {
        match self {
            Self::MalformedXml => QuarantineReason::MalformedXml,
            Self::UnsafeExternalReference => QuarantineReason::UnsafeExternalReference,
            Self::ExternalEntityPolicyViolation => QuarantineReason::ExternalEntityPolicyViolation,
            Self::ExternalDtdPolicyViolation => QuarantineReason::ExternalDtdPolicyViolation,
            Self::ParserResourceLimit => QuarantineReason::MemoryLimitExceeded,
        }
    }
}

/// Errors raised during artifact intake.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IntakeError {
    /// Bytes or metadata required for intake were missing.
    #[error("missing required intake field: {0}")]
    MissingField(&'static str),
    /// Input failed structural or content validation.
    #[error("malformed intake input: {0}")]
    Malformed(String),
    /// Declared hash does not match computed SHA-256.
    #[error("hash mismatch: declared {declared}, computed {computed}")]
    HashMismatch {
        /// Hash provided by the submitter.
        declared: String,
        /// Hash computed from bytes.
        computed: String,
    },
    /// Intake was quarantined for review.
    #[error("quarantined: {reason}: {detail}")]
    Quarantined {
        /// Structured reason.
        reason: QuarantineReason,
        /// Operator-safe detail (no secrets / raw evidence dumps).
        detail: String,
        /// Limit or rule that triggered quarantine, when known.
        rule: Option<String>,
    },
    /// Intake was rejected before storage.
    #[error("rejected: {reason}: {detail}")]
    Rejected {
        /// Structured reason.
        reason: QuarantineReason,
        /// Operator-safe detail.
        detail: String,
    },
    /// Invalid lifecycle transition.
    #[error("invalid intake lifecycle transition: {from} -> {to}")]
    InvalidTransition {
        /// Current state.
        from: String,
        /// Requested state.
        to: String,
    },
    /// Authorization failure.
    #[error("unauthorized intake source: {0}")]
    Unauthorized(String),
    /// A human must approve first; carries the approval id.
    #[error("human approval required: {0}")]
    ApprovalRequired(String),
    /// I/O or persistence failure.
    #[error("intake persistence error: {0}")]
    Persistence(String),
    /// Path safety failure.
    #[error("unsafe path: {0}")]
    UnsafePath(String),
    /// Vault integration failure.
    #[error("vault error: {0}")]
    Vault(String),
    /// Processing timeout.
    #[error("processing timeout after {seconds}s")]
    Timeout {
        /// Seconds elapsed.
        seconds: u64,
    },
}

impl IntakeError {
    /// Quarantine helper.
    #[must_use]
    pub fn quarantine(reason: QuarantineReason, detail: impl Into<String>) -> Self {
        Self::Quarantined {
            reason,
            detail: detail.into(),
            rule: None,
        }
    }

    /// Quarantine helper with triggering rule/limit name.
    #[must_use]
    pub fn quarantine_rule(
        reason: QuarantineReason,
        detail: impl Into<String>,
        rule: impl Into<String>,
    ) -> Self {
        Self::Quarantined {
            reason,
            detail: detail.into(),
            rule: Some(rule.into()),
        }
    }

    /// Reject helper.
    #[must_use]
    pub fn reject(reason: QuarantineReason, detail: impl Into<String>) -> Self {
        Self::Rejected {
            reason,
            detail: detail.into(),
        }
    }

    /// Extract quarantine reason when present.
    #[must_use]
    pub const fn quarantine_reason(&self) -> Option<QuarantineReason> {
        match self {
            Self::Quarantined { reason, .. } | Self::Rejected { reason, .. } => Some(*reason),
            _ => None,
        }
    }
}

impl From<AuthError> for IntakeError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::ApprovalRequired(id) => Self::ApprovalRequired(id),
            AuthError::Store(message)
            | AuthError::DecisionLog(message)
            | AuthError::Serialization(message) => Self::Persistence(message),
            other => Self::Unauthorized(other.to_string()),
        }
    }
}
