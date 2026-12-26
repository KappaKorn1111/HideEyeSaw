//! Domain errors for HideEyeSaw entities.

use thiserror::Error;

/// Errors raised by domain validation, lifecycle, sealing, and persistence.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Identifier was missing or malformed.
    #[error("invalid entity id: {0}")]
    InvalidId(String),
    /// SHA-256 digest was malformed.
    #[error("invalid sha256: {0}")]
    InvalidSha256(String),
    /// Timestamp was missing or not RFC 3339 UTC-compatible.
    #[error("invalid timestamp: {0}")]
    InvalidTimestamp(String),
    /// Schema version is unsupported.
    #[error("unsupported schema version: {0}")]
    UnsupportedSchemaVersion(String),
    /// Unknown JSON field rejected by strict validation.
    #[error("unknown field '{field}' on {entity}")]
    UnknownField {
        /// Entity type name.
        entity: &'static str,
        /// Unknown field name.
        field: String,
    },
    /// Required field missing.
    #[error("missing required field '{field}' on {entity}")]
    MissingField {
        /// Entity type name.
        entity: &'static str,
        /// Missing field name.
        field: &'static str,
    },
    /// Lifecycle transition is not permitted.
    #[error("invalid {entity} lifecycle transition: {from} -> {to}")]
    InvalidTransition {
        /// Entity type name.
        entity: &'static str,
        /// Current state.
        from: String,
        /// Requested state.
        to: String,
    },
    /// Sealed evidence mutation or deletion attempted.
    #[error("sealed evidence is immutable: {0}")]
    SealedImmutable(String),
    /// Metadata contained a prohibited secret key.
    #[error("metadata must not contain secret key '{0}'")]
    SecretInMetadata(String),
    /// Confidence outside 0.0..=1.0.
    #[error("confidence out of range: {0}")]
    InvalidConfidence(String),
    /// Generic validation failure.
    #[error("validation failed: {0}")]
    Validation(String),
    /// Persistence failure message.
    #[error("persistence error: {0}")]
    Persistence(String),
    /// Serialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
}
