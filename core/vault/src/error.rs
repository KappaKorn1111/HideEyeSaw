//! Structured vault errors that never embed secrets.

use hideeyesaw_domain::DomainError;
use hideeyesaw_policy::AuthError;
use thiserror::Error;

/// Vault operation errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Input failed validation.
    #[error("validation failed: {0}")]
    Validation(String),
    /// Policy denied the operation.
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    /// A human must approve first; carries the approval id.
    #[error("human approval required: {0}")]
    ApprovalRequired(String),
    /// Required integrity metadata is missing or invalid (Fortress).
    #[error("integrity metadata rejected: {0}")]
    IntegrityRejected(String),
    /// Content integrity verification failed.
    #[error("integrity verification failed: {0}")]
    IntegrityMismatch(String),
    /// Lifecycle transition is not permitted.
    #[error("invalid vault lifecycle transition: {from} -> {to}")]
    InvalidTransition {
        /// Current state.
        from: String,
        /// Requested state.
        to: String,
    },
    /// Path safety violation (traversal, absolute path, symlink escape).
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),
    /// Encryption is required but unavailable or misconfigured.
    #[error("encryption failure: {0}")]
    Encryption(String),
    /// Key provider could not supply material.
    #[error("key provider unavailable: {0}")]
    KeyUnavailable(String),
    /// Attempted to silently downgrade encryption.
    #[error("encryption downgrade prevented: {0}")]
    EncryptionDowngrade(String),
    /// Sealed evidence mutation rejected.
    #[error("sealed evidence is immutable: {0}")]
    SealedImmutable(String),
    /// Artifact or evidence was not found.
    #[error("not found: {0}")]
    NotFound(String),
    /// Duplicate content conflict (same hash, conflicting size).
    #[error("integrity anomaly: {0}")]
    Conflict(String),
    /// Incomplete ingest detected; requires explicit repair.
    #[error("incomplete ingest: {0}")]
    IncompleteIngest(String),
    /// Chain of custody is broken.
    #[error("chain of custody broken: {0}")]
    BrokenChain(String),
    /// Persistence / filesystem failure.
    #[error("persistence error: {0}")]
    Persistence(String),
    /// Serialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Resource limit exceeded.
    #[error("resource limit exceeded: {0}")]
    ResourceLimit(String),
    /// Domain-layer error.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl VaultError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "vault.validation",
            Self::PolicyDenied(_) => "vault.policy_denied",
            Self::ApprovalRequired(_) => "vault.approval_required",
            Self::IntegrityRejected(_) => "vault.integrity_rejected",
            Self::IntegrityMismatch(_) => "vault.integrity_mismatch",
            Self::InvalidTransition { .. } => "vault.invalid_transition",
            Self::UnsafePath(_) => "vault.unsafe_path",
            Self::Encryption(_) => "vault.encryption",
            Self::KeyUnavailable(_) => "vault.key_unavailable",
            Self::EncryptionDowngrade(_) => "vault.encryption_downgrade",
            Self::SealedImmutable(_) => "vault.sealed_immutable",
            Self::NotFound(_) => "vault.not_found",
            Self::Conflict(_) => "vault.conflict",
            Self::IncompleteIngest(_) => "vault.incomplete_ingest",
            Self::BrokenChain(_) => "vault.broken_chain",
            Self::Persistence(_) => "vault.persistence",
            Self::Serialization(_) => "vault.serialization",
            Self::ResourceLimit(_) => "vault.resource_limit",
            Self::Domain(_) => "vault.domain",
        }
    }

    /// JSON-safe structured error view without secrets.
    #[must_use]
    pub fn to_structured(&self) -> serde_json::Value {
        let approval_id = match self {
            Self::ApprovalRequired(id) => Some(id),
            _ => None,
        };
        serde_json::json!({
            "code": self.code(),
            "approval_id": approval_id,
            "message": self.to_string(),
            "retryable": matches!(
                self,
                Self::Persistence(_) | Self::KeyUnavailable(_) | Self::IncompleteIngest(_)
            ),
        })
    }
}

impl From<AuthError> for VaultError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::ApprovalRequired(id) => Self::ApprovalRequired(id),
            AuthError::Serialization(message) => Self::Serialization(message),
            AuthError::Store(message) | AuthError::DecisionLog(message) => {
                Self::Persistence(message)
            }
            other => Self::PolicyDenied(other.to_string()),
        }
    }
}
