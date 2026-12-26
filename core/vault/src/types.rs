//! Vault-specific enums and records that complement domain entities.

use chrono::{DateTime, Utc};
use hideeyesaw_domain::{EntityId, Metadata, Sha256Hex, SCHEMA_VERSION};
use hideeyesaw_policy::SubjectType;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Vault ingest / artifact processing states (Prompt 05 lifecycle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultLifecycle {
    /// Content received, not yet hashed.
    Received,
    /// Hashing in progress.
    Hashing,
    /// Validating integrity and policy.
    Validating,
    /// Stored in validated vault.
    Stored,
    /// Integrity verified against stored content.
    Verified,
    /// Exact duplicate of canonical content.
    Duplicate,
    /// Quarantined for review.
    Quarantined,
    /// Sealed against ordinary mutation.
    Sealed,
    /// Archived per retention policy.
    Archived,
    /// Rejected before validated storage.
    Rejected,
}

impl VaultLifecycle {
    /// Schema / wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::Hashing => "hashing",
            Self::Validating => "validating",
            Self::Stored => "stored",
            Self::Verified => "verified",
            Self::Duplicate => "duplicate",
            Self::Quarantined => "quarantined",
            Self::Sealed => "sealed",
            Self::Archived => "archived",
            Self::Rejected => "rejected",
        }
    }

    /// Parse from string.
    ///
    /// # Errors
    /// Returns an error when the value is not a known state.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "received" => Ok(Self::Received),
            "hashing" => Ok(Self::Hashing),
            "validating" => Ok(Self::Validating),
            "stored" => Ok(Self::Stored),
            "verified" => Ok(Self::Verified),
            "duplicate" => Ok(Self::Duplicate),
            "quarantined" => Ok(Self::Quarantined),
            "sealed" => Ok(Self::Sealed),
            "archived" => Ok(Self::Archived),
            "rejected" => Ok(Self::Rejected),
            other => Err(format!("unknown vault lifecycle: {other}")),
        }
    }

    /// Whether the artifact is outside validated storage.
    #[must_use]
    pub const fn is_pre_storage(self) -> bool {
        matches!(
            self,
            Self::Received | Self::Hashing | Self::Validating | Self::Rejected
        )
    }

    /// Whether ordinary content retrieval is blocked until review.
    #[must_use]
    pub const fn blocks_retrieval(self) -> bool {
        matches!(self, Self::Quarantined | Self::Rejected)
    }
}

/// Integrity verification states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityStatus {
    /// Digest not yet present.
    Missing,
    /// Awaiting calculation.
    Pending,
    /// Digest calculated, not yet verified against stored bytes.
    Calculated,
    /// Digests and size verified.
    Verified,
    /// Digest or size mismatch.
    Mismatch,
    /// Verification failed (I/O or crypto error).
    Failed,
    /// Quarantined due to integrity failure.
    Quarantined,
}

impl IntegrityStatus {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Pending => "pending",
            Self::Calculated => "calculated",
            Self::Verified => "verified",
            Self::Mismatch => "mismatch",
            Self::Failed => "failed",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Duplicate classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateState {
    /// Unique content.
    Unique,
    /// Exact SHA-256 and size match.
    ExactDuplicate,
    /// Possible duplicate (not used for exact hash match alone).
    PossibleDuplicate,
    /// Same hash with conflicting size or metadata.
    Conflict,
    /// Unresolved relationship.
    Unresolved,
}

impl DuplicateState {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unique => "unique",
            Self::ExactDuplicate => "exact_duplicate",
            Self::PossibleDuplicate => "possible_duplicate",
            Self::Conflict => "conflict",
            Self::Unresolved => "unresolved",
        }
    }
}

/// How a provenance or timestamp value was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueOrigin {
    /// Directly observed from content or system.
    Observed,
    /// Supplied by the operator or caller.
    Supplied,
    /// Inferred by HideEyeSaw.
    Inferred,
    /// Derived from other fields.
    Derived,
    /// Explicitly unknown (never invented).
    Unknown,
}

/// Timestamp quality / precision marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampQuality {
    /// Exact UTC instant.
    Exact,
    /// Approximate.
    Approximate,
    /// Inferred.
    Inferred,
    /// Unknown.
    Unknown,
}

/// Chain-of-custody actor kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    /// Human operator.
    Human,
    /// Service identity.
    Service,
    /// Background job.
    Job,
    /// System / vault internals.
    System,
    /// Schema or storage migration.
    Migration,
    /// AI agent.
    AiAgent,
}

impl From<SubjectType> for ActorType {
    fn from(subject_type: SubjectType) -> Self {
        match subject_type {
            SubjectType::HumanUser => Self::Human,
            SubjectType::AiAgent => Self::AiAgent,
            SubjectType::BackgroundWorker => Self::Job,
            SubjectType::SystemProcess => Self::System,
            SubjectType::ServiceIdentity | SubjectType::ScheduledJob => Self::Service,
        }
    }
}

impl ActorType {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Service => "service",
            Self::Job => "job",
            Self::System => "system",
            Self::Migration => "migration",
            Self::AiAgent => "ai_agent",
        }
    }
}

/// Required chain-of-custody event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainEventType {
    /// Record created.
    Created,
    /// Content received.
    Received,
    /// Imported into HideEyeSaw.
    Imported,
    /// Hashed.
    Hashed,
    /// Validated.
    Validated,
    /// Stored in CAS.
    Stored,
    /// Verified.
    Verified,
    /// Duplicate detected.
    DuplicateDetected,
    /// Accessed.
    Accessed,
    /// Exported.
    Exported,
    /// Annotated.
    Annotated,
    /// Sealed.
    Sealed,
    /// Quarantined.
    Quarantined,
    /// Released from quarantine.
    Released,
    /// Archived.
    Archived,
    /// Integrity check passed.
    IntegrityCheckPassed,
    /// Integrity check failed.
    IntegrityCheckFailed,
    /// Retrieval failed.
    RetrievalFailed,
    /// Mutation rejected.
    MutationRejected,
    /// Deletion rejected.
    DeletionRejected,
    /// Retention action applied.
    RetentionAction,
}

impl ChainEventType {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Received => "received",
            Self::Imported => "imported",
            Self::Hashed => "hashed",
            Self::Validated => "validated",
            Self::Stored => "stored",
            Self::Verified => "verified",
            Self::DuplicateDetected => "duplicate_detected",
            Self::Accessed => "accessed",
            Self::Exported => "exported",
            Self::Annotated => "annotated",
            Self::Sealed => "sealed",
            Self::Quarantined => "quarantined",
            Self::Released => "released",
            Self::Archived => "archived",
            Self::IntegrityCheckPassed => "integrity_check_passed",
            Self::IntegrityCheckFailed => "integrity_check_failed",
            Self::RetrievalFailed => "retrieval_failed",
            Self::MutationRejected => "mutation_rejected",
            Self::DeletionRejected => "deletion_rejected",
            Self::RetentionAction => "retention_action",
        }
    }
}

/// Encryption mode for the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    /// Production default: encryption required.
    Required,
    /// Encryption optional (operator may enable).
    Optional,
    /// Disabled only for synthetic test fixtures.
    DisabledForSyntheticFixtures,
}

impl EncryptionMode {
    /// Wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::DisabledForSyntheticFixtures => "disabled_for_synthetic_fixtures",
        }
    }
}

/// Encryption operational status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionStatus {
    /// Encryption active.
    Active,
    /// Encryption configured but key unavailable.
    KeyUnavailable,
    /// Plaintext fixture mode (tests only).
    FixturePlaintext,
    /// Encryption failed.
    Failed,
}

/// Extended vault provenance (domain `Provenance` remains SSOT on entities).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultProvenance {
    /// Source type (maps to artifact source_type).
    pub source_type: String,
    /// Redacted source reference (never credentials).
    pub source_reference: String,
    /// Collection method.
    pub collection_method: String,
    /// Collector identity.
    pub collected_by: String,
    /// Authorization scope reference.
    pub authorization_scope: String,
    /// Acquisition tool name.
    pub acquisition_tool: String,
    /// Acquisition tool version.
    pub acquisition_tool_version: String,
    /// Host reference (non-secret).
    pub acquisition_host_reference: String,
    /// Acquisition timestamp when known.
    pub acquired_at: DateTime<Utc>,
    /// Import timestamp into HideEyeSaw.
    pub imported_at: DateTime<Utc>,
    /// Quality of acquired_at.
    pub acquired_at_quality: TimestampQuality,
    /// Origin classification for provenance fields.
    pub field_origin: ValueOrigin,
    /// Optional parent artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_artifact_id: Option<EntityId>,
    /// Transformation history entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transformation_history: Vec<String>,
    /// Optional notes (no secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Encryption metadata recorded for stored content (never includes key material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionMetadata {
    /// Whether encryption is enabled for this object.
    pub encryption_enabled: bool,
    /// Mode in effect.
    pub encryption_mode: EncryptionMode,
    /// Algorithm identifier (e.g. `chacha20-poly1305`).
    pub algorithm_identifier: String,
    /// Key reference / identifier (not the key).
    pub key_reference: String,
    /// Key provider name.
    pub key_provider: String,
    /// Nonce/IV metadata description (not the raw secret when avoidable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_or_iv_metadata: Option<String>,
    /// When encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_at: Option<DateTime<Utc>>,
    /// Key rotation version.
    pub key_rotation_version: u32,
    /// Status.
    pub encryption_status: EncryptionStatus,
}

/// Append-only chain-of-custody event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainOfCustodyEvent {
    /// Event id (UUIDv7).
    pub event_id: EntityId,
    /// Event type.
    pub event_type: ChainEventType,
    /// Related artifact when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<EntityId>,
    /// Related evidence when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<EntityId>,
    /// Actor type.
    pub actor_type: ActorType,
    /// Actor id.
    pub actor_id: String,
    /// Action timestamp (UTC).
    pub action_timestamp: DateTime<Utc>,
    /// Clock uncertainty note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_uncertainty: Option<String>,
    /// Reason.
    pub reason: String,
    /// Source reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_reference: Option<String>,
    /// Destination reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_reference: Option<String>,
    /// Previous event hash in the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_event_hash: Option<Sha256Hex>,
    /// This event's SHA-256 hash.
    pub event_hash: Sha256Hex,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Schema version.
    pub schema_version: String,
}

impl ChainOfCustodyEvent {
    /// Current schema version constant.
    #[must_use]
    pub fn schema_version() -> String {
        SCHEMA_VERSION.to_string()
    }
}

/// Duplicate relationship between import attempt and canonical artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicateRelationship {
    /// Relationship id.
    pub id: EntityId,
    /// Canonical stored artifact id.
    pub canonical_artifact_id: EntityId,
    /// Duplicate import artifact id (metadata record).
    pub duplicate_artifact_id: EntityId,
    /// Classification.
    pub state: DuplicateState,
    /// Shared content digest.
    pub sha256: Sha256Hex,
    /// Measured size.
    pub size_bytes: u64,
    /// When detected.
    pub detected_at: DateTime<Utc>,
    /// Schema version.
    pub schema_version: String,
}

/// Integrity verification result record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityVerificationResult {
    /// Artifact id.
    pub artifact_id: EntityId,
    /// Status.
    pub status: IntegrityStatus,
    /// Expected digest.
    pub expected_sha256: Sha256Hex,
    /// Measured digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_sha256: Option<Sha256Hex>,
    /// Expected size.
    pub expected_size_bytes: u64,
    /// Measured size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_size_bytes: Option<u64>,
    /// When verified.
    pub verified_at: DateTime<Utc>,
    /// Actor or job.
    pub verified_by: String,
    /// Details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Vault inspection summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultInspection {
    /// Root path (safe display).
    pub vault_root: String,
    /// Whether initialized.
    pub initialized: bool,
    /// Artifact count.
    pub artifact_count: u64,
    /// Evidence count.
    pub evidence_count: u64,
    /// Blob count.
    pub blob_count: u64,
    /// Incomplete ingest count.
    pub incomplete_ingest_count: u64,
    /// Encryption mode.
    pub encryption_mode: EncryptionMode,
    /// Encryption status.
    pub encryption_status: EncryptionStatus,
    /// Schema version.
    pub schema_version: String,
}

/// Structured command result envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommandResult {
    /// Whether the command succeeded.
    pub ok: bool,
    /// Command name.
    pub command: String,
    /// Result payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Structured error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    /// Audit event id when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_event_id: Option<String>,
}

/// Helper to build empty metadata map.
#[must_use]
pub fn empty_meta_map() -> Map<String, Value> {
    Map::new()
}
