//! Domain entity types aligned with `schemas/*/v1`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::cmp::Ordering;

use crate::common::{
    Confidence, ErrorObject, Labels, Metadata, Priority, Provenance, ResourceLimits, SchemaVersion,
    Severity,
};
use crate::error::DomainError;
use crate::hash::Sha256Hex;
use crate::ids::EntityId;
use crate::lifecycle::{
    assert_artifact_transition, assert_case_transition, assert_detection_transition,
    assert_device_transition, assert_evidence_transition, assert_job_transition,
    assert_policy_transition, assert_timeline_transition, assert_update_transition,
    record_transition, LifecycleTransition,
};

/// Artifact entity type const.
pub const ARTIFACT_TYPE: &str = "artifact";
/// Evidence entity type const.
pub const EVIDENCE_TYPE: &str = "evidence";
/// Detection entity type const.
pub const DETECTION_TYPE: &str = "detection";
/// Timeline event entity type const.
pub const TIMELINE_EVENT_TYPE: &str = "timeline_event";
/// Case entity type const.
pub const CASE_TYPE: &str = "case";
/// Device entity type const.
pub const DEVICE_TYPE: &str = "device";
/// Update entity type const.
pub const UPDATE_TYPE: &str = "update";
/// Job entity type const.
pub const JOB_TYPE: &str = "job";
/// Policy entity type const.
pub const POLICY_TYPE: &str = "policy";

macro_rules! str_enum {
    ($name:ident, $doc:literal, $($variant:ident => $value:literal),+ $(,)?) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $(
                #[doc = $value]
                $variant,
            )+
        }
        impl $name {
            /// String form matching the schema enum value.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $value,)+
                }
            }
        }
    };
}

str_enum!(
    ArtifactLifecycle,
    "Artifact lifecycle states.",
    Imported => "imported",
    Validated => "validated",
    Quarantined => "quarantined",
    Sealed => "sealed",
    Rejected => "rejected",
    Archived => "archived",
);
str_enum!(
    ArtifactKind,
    "Artifact content kinds.",
    EventLog => "event_log",
    FilesystemRecord => "filesystem_record",
    RegistryRecord => "registry_record",
    Telemetry => "telemetry",
    Firmware => "firmware",
    UpdatePackage => "update_package",
    Report => "report",
    Archive => "archive",
    Configuration => "configuration",
    ResearchMetadata => "research_metadata",
    Unknown => "unknown",
);
str_enum!(
    ArtifactSourceType,
    "How an artifact entered HideEyeSaw.",
    LocalImport => "local_import",
    AuthorizedCollection => "authorized_collection",
    Generated => "generated",
    VirtualDevice => "virtual_device",
    PhysicalDevice => "physical_device",
    TestFixture => "test_fixture",
);
str_enum!(
    EvidenceLifecycle,
    "Evidence lifecycle states.",
    Observed => "observed",
    Reviewed => "reviewed",
    Sealed => "sealed",
    Rejected => "rejected",
    Archived => "archived",
);
str_enum!(
    EvidenceType,
    "Evidence observation kinds.",
    Event => "event",
    FileObservation => "file_observation",
    ProcessObservation => "process_observation",
    AccountObservation => "account_observation",
    RegistryObservation => "registry_observation",
    NetworkObservation => "network_observation",
    ConfigurationObservation => "configuration_observation",
    FirmwareObservation => "firmware_observation",
    UpdateObservation => "update_observation",
    AnalystNote => "analyst_note",
    DerivedObservation => "derived_observation",
);
str_enum!(
    LocationKind,
    "How an evidence location is addressed.",
    EventId => "event_id",
    RecordNumber => "record_number",
    ByteOffset => "byte_offset",
    Path => "path",
    StructuredField => "structured_field",
);
str_enum!(
    RedactionStatus,
    "Evidence redaction status.",
    None => "none",
    Partial => "partial",
    Full => "full",
);
str_enum!(
    DetectionLifecycle,
    "Detection lifecycle states.",
    New => "new",
    Triaged => "triaged",
    Confirmed => "confirmed",
    FalsePositive => "false_positive",
    Dismissed => "dismissed",
    Archived => "archived",
);
str_enum!(
    DetectionKind,
    "Detection kinds.",
    RuleMatch => "rule_match",
    Correlation => "correlation",
    Anomaly => "anomaly",
    IntegrityFailure => "integrity_failure",
    UpdateFailure => "update_failure",
    PolicyViolation => "policy_violation",
    AnalystFinding => "analyst_finding",
);
str_enum!(
    AnalystDecision,
    "Analyst decision on a detection.",
    Pending => "pending",
    Confirmed => "confirmed",
    FalsePositive => "false_positive",
    Dismissed => "dismissed",
);
str_enum!(
    TimelineLifecycle,
    "Timeline event lifecycle states.",
    Recorded => "recorded",
    Reviewed => "reviewed",
    Published => "published",
    Archived => "archived",
);
str_enum!(
    TimestampQuality,
    "Quality of a timeline timestamp.",
    Exact => "exact",
    Approximate => "approximate",
    Inferred => "inferred",
    Range => "range",
    Unknown => "unknown",
);
str_enum!(
    CaseLifecycle,
    "Case lifecycle states.",
    Draft => "draft",
    Open => "open",
    Triage => "triage",
    Investigating => "investigating",
    Review => "review",
    Closed => "closed",
    Archived => "archived",
);
str_enum!(
    CaseKind,
    "Case kinds.",
    ForensicReview => "forensic_review",
    MalwareResearch => "malware_research",
    FirmwareReview => "firmware_review",
    UpdateReview => "update_review",
    SecurityValidation => "security_validation",
    IncidentAnalysis => "incident_analysis",
    EngineeringInvestigation => "engineering_investigation",
);
str_enum!(
    DeviceLifecycle,
    "Device lifecycle states.",
    Unknown => "unknown",
    Unverified => "unverified",
    Verified => "verified",
    Quarantined => "quarantined",
    Revoked => "revoked",
    Retired => "retired",
);
str_enum!(
    DeviceKind,
    "Device kinds.",
    Virtual => "virtual",
    Development => "development",
    Test => "test",
    Production => "production",
    Recovery => "recovery",
);
str_enum!(
    TrustState,
    "Device trust states.",
    Unknown => "unknown",
    Unverified => "unverified",
    Verified => "verified",
    Quarantined => "quarantined",
    Revoked => "revoked",
);
str_enum!(
    Architecture,
    "Device CPU architectures.",
    Armv7 => "armv7",
    Armv7em => "armv7em",
    Aarch64 => "aarch64",
    X86_64 => "x86_64",
    Riscv64 => "riscv64",
);
str_enum!(
    UpdateLifecycle,
    "Update package lifecycle states.",
    Draft => "draft",
    Built => "built",
    Signed => "signed",
    Verified => "verified",
    Staged => "staged",
    Installing => "installing",
    Healthy => "healthy",
    Failed => "failed",
    RolledBack => "rolled_back",
    Rejected => "rejected",
    Revoked => "revoked",
);
str_enum!(
    PackageType,
    "Update package types.",
    Firmware => "firmware",
    Bootloader => "bootloader",
    Kernel => "kernel",
    RootFilesystem => "root_filesystem",
    Application => "application",
    Configuration => "configuration",
    Recovery => "recovery",
    Combined => "combined",
);
str_enum!(
    JobLifecycle,
    "Job lifecycle states.",
    Queued => "queued",
    Running => "running",
    Succeeded => "succeeded",
    Failed => "failed",
    Cancelled => "cancelled",
    TimedOut => "timed_out",
    Blocked => "blocked",
);
str_enum!(
    JobKind,
    "Job kinds.",
    Ingest => "ingest",
    Parse => "parse",
    Validate => "validate",
    Detect => "detect",
    Correlate => "correlate",
    BuildReport => "build_report",
    BuildFirmware => "build_firmware",
    ValidateUpdate => "validate_update",
    SimulateBoot => "simulate_boot",
    SimulateUpdate => "simulate_update",
    SimulateRollback => "simulate_rollback",
    SchemaMigration => "schema_migration",
);
str_enum!(
    PolicyLifecycle,
    "Policy lifecycle states.",
    Draft => "draft",
    Active => "active",
    Suspended => "suspended",
    Expired => "expired",
    Revoked => "revoked",
    Archived => "archived",
);
str_enum!(
    PolicyKind,
    "Policy kinds.",
    Access => "access",
    Evidence => "evidence",
    Case => "case",
    Job => "job",
    Device => "device",
    Sandbox => "sandbox",
    Update => "update",
    Build => "build",
    Export => "export",
    Retention => "retention",
    Approval => "approval",
    AiPermission => "ai_permission",
    Administrative => "administrative",
);
str_enum!(
    PolicyEffect,
    "Policy effects.",
    Allow => "allow",
    Deny => "deny",
    RequireApproval => "require_approval",
);
str_enum!(
    RollbackStrategy,
    "Update rollback strategies.",
    PreviousKnownGood => "previous_known_good",
    FactoryImage => "factory_image",
    Manual => "manual",
    NoneExplicit => "none_explicit",
);

fn expect_entity_type(got: &str, expected: &str) -> Result<(), DomainError> {
    if got == expected {
        Ok(())
    } else {
        Err(DomainError::Validation(format!(
            "entity_type must be {expected}, got {got}"
        )))
    }
}

/// Evidence location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceLocation {
    /// Location kind.
    pub kind: LocationKind,
    /// Location value.
    pub value: String,
}

/// Observation body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// Summary without overstating conclusions.
    pub summary: String,
    /// Whether the observation is derived or inferred.
    pub derived: bool,
    /// Optional structured details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Map<String, Value>>,
}

/// Case scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseScope {
    /// Authorization reference.
    pub authorization_reference: String,
    /// Authorized systems.
    pub systems: Vec<String>,
    /// Environments.
    pub environments: Vec<String>,
}

/// Analyst note attached to a case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseNote {
    /// Note identifier.
    pub id: EntityId,
    /// Note body.
    pub body: String,
    /// When the note was created.
    pub created_at: DateTime<Utc>,
    /// Author identity.
    pub author_id: String,
}

/// Signature metadata (no private keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureMetadata {
    /// Algorithm label.
    pub algorithm: String,
    /// Public key identifier.
    pub public_key_id: String,
    /// Whether signature bytes are present.
    pub signature_present: bool,
    /// Whether the signature verified.
    pub signature_valid: bool,
}

/// Rollback policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackPolicy {
    /// Strategy.
    pub strategy: RollbackStrategy,
    /// Whether rollback is automatic.
    pub automatic: bool,
    /// Maximum rollback attempts.
    pub max_attempts: u32,
}

/// Artifact entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`artifact`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: ArtifactLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Artifact kind.
    pub artifact_type: ArtifactKind,
    /// Media type.
    pub media_type: String,
    /// Original filename.
    pub filename: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Content hash.
    pub sha256: Sha256Hex,
    /// Source type.
    pub source_type: ArtifactSourceType,
    /// Source reference.
    pub source_reference: String,
    /// Acquisition timestamp.
    pub acquired_at: DateTime<Utc>,
    /// Storage reference.
    pub storage_reference: String,
    /// Provenance.
    pub provenance: Provenance,
}

impl Artifact {
    /// Validate entity type and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, ARTIFACT_TYPE)?;
        self.metadata.validate()
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: ArtifactLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_artifact_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Evidence entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`evidence`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: EvidenceLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Source artifact identifier.
    pub artifact_id: EntityId,
    /// Evidence type.
    pub evidence_type: EvidenceType,
    /// Location within the artifact.
    pub location: EvidenceLocation,
    /// Observation timestamp.
    pub observed_at: DateTime<Utc>,
    /// Observation body.
    pub observation: Observation,
    /// Provenance.
    pub provenance: Provenance,
    /// Confidence score.
    pub confidence: Confidence,
    /// Optional case identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<EntityId>,
    /// Related entity identifiers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_entity_ids: Option<Vec<EntityId>>,
    /// Source record identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_record_id: Option<String>,
    /// Content digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<Sha256Hex>,
    /// Redaction status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redaction_status: Option<RedactionStatus>,
    /// Identifier of the record this correction supersedes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_id: Option<EntityId>,
    /// Correction reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_reason: Option<String>,
    /// Seal timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_at: Option<DateTime<Utc>>,
    /// Hash of the sealed record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_record_hash: Option<Sha256Hex>,
    /// Previous seal hash in a correction chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_seal_hash: Option<Sha256Hex>,
}

impl Evidence {
    /// Validate entity type, metadata, and sealed-field requirements.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, EVIDENCE_TYPE)?;
        self.metadata.validate()?;
        if self.lifecycle_state == EvidenceLifecycle::Sealed
            && (self.sealed_at.is_none() || self.sealed_record_hash.is_none())
        {
            return Err(DomainError::Validation(
                "sealed evidence requires sealed_at and sealed_record_hash".into(),
            ));
        }
        Ok(())
    }

    /// Transition lifecycle state.
    ///
    /// Sealing must go through [`crate::sealing::seal_evidence`] so the integrity hash is recorded.
    ///
    /// # Errors
    /// Returns invalid transition or sealed-immutability errors.
    pub fn transition_to(
        &mut self,
        to: EvidenceLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        if self.lifecycle_state == EvidenceLifecycle::Sealed && to != EvidenceLifecycle::Archived {
            return Err(DomainError::SealedImmutable(format!(
                "cannot transition sealed evidence {} via {actor}",
                self.id
            )));
        }
        if to == EvidenceLifecycle::Sealed {
            return Err(DomainError::Validation(
                "seal evidence with seal_evidence so sealed_record_hash is recorded".into(),
            ));
        }
        assert_evidence_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Detection entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detection {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`detection`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: DetectionLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Rule identifier.
    pub rule_id: String,
    /// Rule version.
    pub rule_version: String,
    /// Source artifact identifiers.
    pub source_artifact_ids: Vec<EntityId>,
    /// Evidence identifiers.
    pub evidence_ids: Vec<EntityId>,
    /// Detection type.
    pub detection_type: DetectionKind,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// Title.
    pub title: String,
    /// Explanation.
    pub explanation: String,
    /// Optional analyst decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_decision: Option<AnalystDecision>,
}

impl Detection {
    /// Validate references, entity type, and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, DETECTION_TYPE)?;
        self.metadata.validate()?;
        if self.source_artifact_ids.is_empty() && self.evidence_ids.is_empty() {
            return Err(DomainError::Validation(
                "detection must reference at least one artifact or evidence".into(),
            ));
        }
        Ok(())
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: DetectionLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_detection_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Timeline event entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineEvent {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`timeline_event`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: TimelineLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Event type.
    pub event_type: String,
    /// Observed timestamp.
    pub observed_at: DateTime<Utc>,
    /// Timestamp quality.
    pub timestamp_quality: TimestampQuality,
    /// Source reference.
    pub source_reference: String,
    /// Description.
    pub description: String,
    /// Related entity identifiers.
    pub related_entity_ids: Vec<EntityId>,
    /// Confidence.
    pub confidence: Confidence,
    /// Raw source timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_timestamp_raw: Option<String>,
    /// Optional case identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<EntityId>,
}

impl TimelineEvent {
    /// Validate entity type and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, TIMELINE_EVENT_TYPE)?;
        self.metadata.validate()
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: TimelineLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_timeline_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Deterministic ordering for timeline events: `(observed_at, id)`.
#[must_use]
pub fn compare_timeline(left: &TimelineEvent, right: &TimelineEvent) -> Ordering {
    match left.observed_at.cmp(&right.observed_at) {
        Ordering::Equal => left.id.cmp(&right.id),
        other => other,
    }
}

/// Case entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`case`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: CaseLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Case type.
    pub case_type: CaseKind,
    /// Priority.
    pub priority: Priority,
    /// Authorization scope.
    pub scope: CaseScope,
    /// Owner reference.
    pub owner_reference: String,
    /// Artifact identifiers.
    pub artifact_ids: Vec<EntityId>,
    /// Evidence identifiers.
    pub evidence_ids: Vec<EntityId>,
    /// Detection identifiers.
    pub detection_ids: Vec<EntityId>,
    /// Timeline event identifiers.
    pub timeline_event_ids: Vec<EntityId>,
    /// Closure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_reason: Option<String>,
    /// Analyst notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<CaseNote>>,
}

impl Case {
    /// Validate entity type and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, CASE_TYPE)?;
        self.metadata.validate()?;
        if self.lifecycle_state == CaseLifecycle::Closed && self.closure_reason.is_none() {
            return Err(DomainError::Validation(
                "closing a case requires closure_reason".into(),
            ));
        }
        Ok(())
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition or validation errors.
    pub fn transition_to(
        &mut self,
        to: CaseLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_case_transition(self.lifecycle_state.as_str(), to.as_str())?;
        if to == CaseLifecycle::Closed && reason.is_none() && self.closure_reason.is_none() {
            return Err(DomainError::Validation(
                "closing a case requires closure_reason".into(),
            ));
        }
        if to == CaseLifecycle::Closed {
            if let Some(closure) = reason.clone() {
                self.closure_reason = Some(closure);
            }
        }
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Device entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`device`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: DeviceLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Stable device identifier.
    pub device_identifier: String,
    /// Device type.
    pub device_type: DeviceKind,
    /// Hardware family.
    pub hardware_family: String,
    /// Hardware revision.
    pub hardware_revision: String,
    /// Architecture.
    pub architecture: Architecture,
    /// Firmware version.
    pub firmware_version: String,
    /// Operating system version.
    pub operating_system_version: String,
    /// Capabilities.
    pub capabilities: Vec<String>,
    /// Trust state.
    pub trust_state: TrustState,
    /// Optional firmware artifact identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_artifact_id: Option<EntityId>,
}

impl Device {
    /// Validate entity type and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, DEVICE_TYPE)?;
        self.metadata.validate()
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: DeviceLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_device_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Update package entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`update`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: UpdateLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Package version.
    pub package_version: String,
    /// Package type.
    pub package_type: PackageType,
    /// Target device family.
    pub target_device_family: String,
    /// Compatible hardware revisions.
    pub compatible_hardware_revisions: Vec<String>,
    /// Artifact identifiers.
    pub artifact_ids: Vec<EntityId>,
    /// Package hash.
    pub package_sha256: Sha256Hex,
    /// Signature metadata.
    pub signature_metadata: SignatureMetadata,
    /// Release notes.
    pub release_notes: String,
    /// Rollback policy.
    pub rollback_policy: RollbackPolicy,
    /// Optional failure object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ErrorObject>,
    /// Whether downgrade is permitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_permitted: Option<bool>,
}

impl Update {
    /// Validate entity type, metadata, and artifact references.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, UPDATE_TYPE)?;
        self.metadata.validate()?;
        if self.artifact_ids.is_empty() {
            return Err(DomainError::Validation(
                "update requires at least one artifact_id".into(),
            ));
        }
        Ok(())
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: UpdateLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_update_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Job entity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Stable identifier.
    pub id: EntityId,
    /// Entity type discriminator (`job`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: JobLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Job type.
    pub job_type: JobKind,
    /// Input entity identifiers.
    pub input_entity_ids: Vec<EntityId>,
    /// Output entity identifiers.
    pub output_entity_ids: Vec<EntityId>,
    /// Requesting actor.
    pub requested_by: String,
    /// Priority.
    pub priority: Priority,
    /// Attempt count.
    pub attempt_count: u32,
    /// Resource limits.
    pub resource_limits: ResourceLimits,
    /// Start timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    /// Completion timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
    /// Optional failure object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<ErrorObject>,
    /// Optional cancellation reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_reason: Option<String>,
}

impl Job {
    /// Validate entity type and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, JOB_TYPE)?;
        self.metadata.validate()
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: JobLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_job_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

/// Policy entity.
///
/// Prompt 07 authorization fields map onto this SSOT as follows:
/// - `policy_id` → [`Policy::id`]
/// - `subject_selector` → [`Policy::subject`]
/// - `resource_selector` → [`Policy::resource`]
/// - `obligations`, `approval_requirement`, `valid_from`, and `reason` are
///   optional additive fields (also readable from `conditions` for legacy rows).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Stable identifier (`policy_id`).
    pub id: EntityId,
    /// Entity type discriminator (`policy`).
    pub entity_type: String,
    /// Schema version.
    pub schema_version: SchemaVersion,
    /// Created timestamp.
    pub created_at: DateTime<Utc>,
    /// Updated timestamp.
    pub updated_at: DateTime<Utc>,
    /// Lifecycle state.
    pub lifecycle_state: PolicyLifecycle,
    /// Labels.
    pub labels: Labels,
    /// Non-secret metadata.
    pub metadata: Metadata,
    /// Policy type.
    pub policy_type: PolicyKind,
    /// Subject selector (`subject_selector`).
    pub subject: String,
    /// Action.
    pub action: String,
    /// Resource selector (`resource_selector`).
    pub resource: String,
    /// Effect.
    pub effect: PolicyEffect,
    /// Conditions.
    pub conditions: Map<String, Value>,
    /// Numeric priority (higher evaluates first).
    pub priority: u32,
    /// Policy version string.
    pub version: String,
    /// Creating actor.
    pub created_by: String,
    /// Optional obligations attached to an allow / require_approval decision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<Value>,
    /// Optional structured approval requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_requirement: Option<Value>,
    /// Optional validity start timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<DateTime<Utc>>,
    /// Optional expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Optional human-readable policy reason / intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Policy {
    /// Validate entity type and metadata.
    ///
    /// # Errors
    /// Returns validation errors.
    pub fn validate(&self) -> Result<(), DomainError> {
        expect_entity_type(&self.entity_type, POLICY_TYPE)?;
        self.metadata.validate()
    }

    /// Transition lifecycle state.
    ///
    /// # Errors
    /// Returns invalid transition errors.
    pub fn transition_to(
        &mut self,
        to: PolicyLifecycle,
        actor: &str,
        reason: Option<String>,
    ) -> Result<LifecycleTransition, DomainError> {
        assert_policy_transition(self.lifecycle_state.as_str(), to.as_str())?;
        let transition =
            record_transition(self.lifecycle_state.as_str(), to.as_str(), actor, reason);
        self.lifecycle_state = to;
        self.updated_at = transition.at;
        Ok(transition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::SCHEMA_VERSION;
    use chrono::TimeZone;
    use std::fs;
    use std::path::PathBuf;

    fn fixture(rel: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel)
    }

    fn load(rel: &str) -> String {
        fs::read_to_string(fixture(rel)).unwrap()
    }

    fn ts() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2024, 6, 1, 12, 0, 0).unwrap()
    }

    #[test]
    fn artifact_fixture_roundtrip_and_unknown_field() {
        let raw = load("schemas/artifact/v1/fixtures/valid-minimum.json");
        let artifact: Artifact = serde_json::from_str(&raw).unwrap();
        artifact.validate().unwrap();
        assert_eq!(artifact.entity_type, ARTIFACT_TYPE);
        let mut value: Value = serde_json::from_str(&raw).unwrap();
        value["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<Artifact>(value).is_err());
    }

    #[test]
    fn remaining_fixtures_deserialize() {
        let evidence: Evidence =
            serde_json::from_str(&load("schemas/evidence/v1/fixtures/valid-minimum.json")).unwrap();
        evidence.validate().unwrap();
        let detection: Detection =
            serde_json::from_str(&load("schemas/detection/v1/fixtures/valid-minimum.json"))
                .unwrap();
        detection.validate().unwrap();
        let timeline: TimelineEvent = serde_json::from_str(&load(
            "schemas/timeline-event/v1/fixtures/valid-minimum.json",
        ))
        .unwrap();
        timeline.validate().unwrap();
        let case: Case =
            serde_json::from_str(&load("schemas/case/v1/fixtures/valid-minimum.json")).unwrap();
        case.validate().unwrap();
        let device: Device =
            serde_json::from_str(&load("schemas/device/v1/fixtures/valid-minimum.json")).unwrap();
        device.validate().unwrap();
        let update: Update =
            serde_json::from_str(&load("schemas/update/v1/fixtures/valid-minimum.json")).unwrap();
        update.validate().unwrap();
        let job: Job =
            serde_json::from_str(&load("schemas/job/v1/fixtures/valid-minimum.json")).unwrap();
        job.validate().unwrap();
        let policy: Policy =
            serde_json::from_str(&load("schemas/policy/v1/fixtures/valid-minimum.json")).unwrap();
        policy.validate().unwrap();
        let _ = SCHEMA_VERSION;
    }

    #[test]
    fn artifact_transition_to_updates_state() {
        let mut artifact: Artifact =
            serde_json::from_str(&load("schemas/artifact/v1/fixtures/valid-minimum.json")).unwrap();
        artifact
            .transition_to(ArtifactLifecycle::Validated, "tester", None)
            .unwrap();
        assert_eq!(artifact.lifecycle_state, ArtifactLifecycle::Validated);
        assert!(artifact
            .transition_to(ArtifactLifecycle::Imported, "tester", None)
            .is_err());
    }

    #[test]
    fn timeline_ordering_uses_id_tiebreak() {
        let later_id = EntityId::parse("018f1a2b-3c4d-7000-8000-000000000002").unwrap();
        let earlier_id = EntityId::parse("018f1a2b-3c4d-7000-8000-000000000001").unwrap();
        let make = |id: EntityId| TimelineEvent {
            id,
            entity_type: TIMELINE_EVENT_TYPE.into(),
            schema_version: SchemaVersion::v1(),
            created_at: ts(),
            updated_at: ts(),
            lifecycle_state: TimelineLifecycle::Recorded,
            labels: Labels::new(),
            metadata: Metadata::empty(),
            event_type: "x".into(),
            observed_at: ts(),
            timestamp_quality: TimestampQuality::Exact,
            source_reference: "e".into(),
            description: "d".into(),
            related_entity_ids: vec![],
            confidence: Confidence::new(1.0).unwrap(),
            source_timestamp_raw: None,
            case_id: None,
        };
        let mut events = [make(later_id), make(earlier_id)];
        events.sort_by(compare_timeline);
        assert_eq!(events[0].id, earlier_id);
    }
}
