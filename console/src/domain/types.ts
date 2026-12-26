/** HideEyeSaw Prompt 03 domain types — keep in sync with schemas/<entity>/v1. */

export const SCHEMA_VERSION = "1.0.0" as const;
export type SchemaVersion = typeof SCHEMA_VERSION;

/** RFC 9562 UUID string (newly created IDs are UUIDv7). */
export type EntityId = string;

export type Rfc3339Utc = string;

export type Sha256Hex = string;

export type Confidence = number;

export type Severity = "informational" | "low" | "medium" | "high" | "critical";

export type Priority = "low" | "medium" | "high" | "critical";

export type Labels = Readonly<Record<string, string>>;

export type Metadata = Readonly<Record<string, unknown>>;

export interface Provenance {
  readonly source: string;
  readonly method: string;
  readonly recorded_at: Rfc3339Utc;
  readonly actor_id?: string;
  readonly notes?: string;
}

export interface ResourceLimits {
  readonly timeout_seconds: number;
  readonly max_memory_mb: number;
  readonly max_cpu_percent?: number;
  readonly max_disk_mb?: number;
}

export interface ErrorObject {
  readonly code: string;
  readonly message: string;
  readonly details?: Readonly<Record<string, unknown>>;
  readonly retryable?: boolean;
}

export interface AuditMetadata {
  readonly actor_id: string;
  readonly action: string;
  readonly occurred_at: Rfc3339Utc;
  readonly outcome: "allowed" | "denied" | "error";
  readonly reason?: string;
  readonly job_id?: EntityId;
  readonly correlation_id?: string;
}

export interface EntityEnvelope {
  readonly id: EntityId;
  readonly entity_type: string;
  readonly schema_version: SchemaVersion;
  readonly created_at: Rfc3339Utc;
  readonly updated_at: Rfc3339Utc;
  readonly lifecycle_state: string;
  readonly labels: Labels;
  readonly metadata: Metadata;
}

export type ArtifactType =
  | "event_log"
  | "filesystem_record"
  | "registry_record"
  | "telemetry"
  | "firmware"
  | "update_package"
  | "report"
  | "archive"
  | "configuration"
  | "research_metadata"
  | "unknown";

export type ArtifactSourceType =
  | "local_import"
  | "authorized_collection"
  | "generated"
  | "virtual_device"
  | "physical_device"
  | "test_fixture";

export type ArtifactLifecycle =
  "imported" | "validated" | "quarantined" | "sealed" | "rejected" | "archived";

export interface Artifact extends EntityEnvelope {
  readonly entity_type: "artifact";
  readonly lifecycle_state: ArtifactLifecycle;
  readonly artifact_type: ArtifactType;
  readonly media_type: string;
  readonly filename: string;
  readonly size_bytes: number;
  readonly sha256: Sha256Hex;
  readonly source_type: ArtifactSourceType;
  readonly source_reference: string;
  readonly acquired_at: Rfc3339Utc;
  readonly storage_reference: string;
  readonly provenance: Provenance;
}

export type EvidenceType =
  | "event"
  | "file_observation"
  | "process_observation"
  | "account_observation"
  | "registry_observation"
  | "network_observation"
  | "configuration_observation"
  | "firmware_observation"
  | "update_observation"
  | "analyst_note"
  | "derived_observation";

export type EvidenceLifecycle =
  "observed" | "reviewed" | "sealed" | "rejected" | "archived";

export interface EvidenceLocation {
  readonly kind:
    "event_id" | "record_number" | "byte_offset" | "path" | "structured_field";
  readonly value: string;
}

export interface Observation {
  readonly summary: string;
  readonly derived: boolean;
  readonly details?: Readonly<Record<string, unknown>>;
}

export interface Evidence extends EntityEnvelope {
  readonly entity_type: "evidence";
  readonly lifecycle_state: EvidenceLifecycle;
  readonly artifact_id: EntityId;
  readonly evidence_type: EvidenceType;
  readonly location: EvidenceLocation;
  readonly observed_at: Rfc3339Utc;
  readonly observation: Observation;
  readonly provenance: Provenance;
  readonly confidence: Confidence;
  readonly case_id?: EntityId;
  readonly related_entity_ids?: readonly EntityId[];
  readonly source_record_id?: string;
  readonly content_digest?: Sha256Hex;
  readonly redaction_status?: "none" | "partial" | "full";
  readonly supersedes_id?: EntityId;
  readonly correction_reason?: string;
  readonly sealed_at?: Rfc3339Utc;
  readonly sealed_record_hash?: Sha256Hex;
  readonly previous_seal_hash?: Sha256Hex;
}

export type DetectionType =
  | "rule_match"
  | "correlation"
  | "anomaly"
  | "integrity_failure"
  | "update_failure"
  | "policy_violation"
  | "analyst_finding";

export type DetectionLifecycle =
  "new" | "triaged" | "confirmed" | "false_positive" | "dismissed" | "archived";

export interface Detection extends EntityEnvelope {
  readonly entity_type: "detection";
  readonly lifecycle_state: DetectionLifecycle;
  readonly rule_id: string;
  readonly rule_version: string;
  readonly source_artifact_ids: readonly EntityId[];
  readonly evidence_ids: readonly EntityId[];
  readonly detection_type: DetectionType;
  readonly severity: Severity;
  readonly confidence: Confidence;
  readonly title: string;
  readonly explanation: string;
  readonly analyst_decision?: "pending" | "confirmed" | "false_positive" | "dismissed";
}

export type TimestampQuality = "exact" | "approximate" | "inferred" | "range" | "unknown";

export type TimelineEventLifecycle = "recorded" | "reviewed" | "published" | "archived";

export interface TimelineEvent extends EntityEnvelope {
  readonly entity_type: "timeline_event";
  readonly lifecycle_state: TimelineEventLifecycle;
  readonly event_type: string;
  readonly observed_at: Rfc3339Utc;
  readonly timestamp_quality: TimestampQuality;
  readonly source_reference: string;
  readonly description: string;
  readonly related_entity_ids: readonly EntityId[];
  readonly confidence: Confidence;
  readonly source_timestamp_raw?: string;
  readonly case_id?: EntityId;
}

export type CaseType =
  | "forensic_review"
  | "malware_research"
  | "firmware_review"
  | "update_review"
  | "security_validation"
  | "incident_analysis"
  | "engineering_investigation";

export type CaseLifecycle =
  "draft" | "open" | "triage" | "investigating" | "review" | "closed" | "archived";

export interface CaseScope {
  readonly authorization_reference: string;
  readonly systems: readonly string[];
  readonly environments: readonly string[];
}

export interface Case extends EntityEnvelope {
  readonly entity_type: "case";
  readonly lifecycle_state: CaseLifecycle;
  readonly title: string;
  readonly description: string;
  readonly case_type: CaseType;
  readonly priority: Priority;
  readonly scope: CaseScope;
  readonly owner_reference: string;
  readonly artifact_ids: readonly EntityId[];
  readonly evidence_ids: readonly EntityId[];
  readonly detection_ids: readonly EntityId[];
  readonly timeline_event_ids: readonly EntityId[];
  readonly closure_reason?: string;
}

export type DeviceType = "virtual" | "development" | "test" | "production" | "recovery";

export type TrustState =
  "unknown" | "unverified" | "verified" | "quarantined" | "revoked";

export type DeviceLifecycle =
  "unknown" | "unverified" | "verified" | "quarantined" | "revoked" | "retired";

export interface Device extends EntityEnvelope {
  readonly entity_type: "device";
  readonly lifecycle_state: DeviceLifecycle;
  readonly device_identifier: string;
  readonly device_type: DeviceType;
  readonly hardware_family: string;
  readonly hardware_revision: string;
  readonly architecture: "armv7" | "armv7em" | "aarch64" | "x86_64" | "riscv64";
  readonly firmware_version: string;
  readonly operating_system_version: string;
  readonly capabilities: readonly string[];
  readonly trust_state: TrustState;
  readonly firmware_artifact_id?: EntityId;
}

export type PackageType =
  | "firmware"
  | "bootloader"
  | "kernel"
  | "root_filesystem"
  | "application"
  | "configuration"
  | "recovery"
  | "combined";

export type UpdateLifecycle =
  | "draft"
  | "built"
  | "signed"
  | "verified"
  | "staged"
  | "installing"
  | "healthy"
  | "failed"
  | "rolled_back"
  | "rejected"
  | "revoked";

export interface SignatureMetadata {
  readonly algorithm: string;
  readonly public_key_id: string;
  readonly signature_present: boolean;
  readonly signature_valid: boolean;
}

export interface RollbackPolicy {
  readonly strategy: "previous_known_good" | "factory_image" | "manual" | "none_explicit";
  readonly automatic: boolean;
  readonly max_attempts: number;
}

export interface Update extends EntityEnvelope {
  readonly entity_type: "update";
  readonly lifecycle_state: UpdateLifecycle;
  readonly package_version: string;
  readonly package_type: PackageType;
  readonly target_device_family: string;
  readonly compatible_hardware_revisions: readonly string[];
  readonly artifact_ids: readonly EntityId[];
  readonly package_sha256: Sha256Hex;
  readonly signature_metadata: SignatureMetadata;
  readonly release_notes: string;
  readonly rollback_policy: RollbackPolicy;
  readonly failure?: ErrorObject;
  readonly downgrade_permitted?: boolean;
}

export type JobType =
  | "ingest"
  | "parse"
  | "validate"
  | "detect"
  | "correlate"
  | "build_report"
  | "build_firmware"
  | "validate_update"
  | "simulate_boot"
  | "simulate_update"
  | "simulate_rollback"
  | "schema_migration";

export type JobLifecycle =
  "queued" | "running" | "succeeded" | "failed" | "cancelled" | "timed_out" | "blocked";

export interface Job extends EntityEnvelope {
  readonly entity_type: "job";
  readonly lifecycle_state: JobLifecycle;
  readonly job_type: JobType;
  readonly input_entity_ids: readonly EntityId[];
  readonly output_entity_ids: readonly EntityId[];
  readonly requested_by: string;
  readonly priority: Priority;
  readonly attempt_count: number;
  readonly resource_limits: ResourceLimits;
  readonly started_at?: Rfc3339Utc;
  readonly completed_at?: Rfc3339Utc;
  readonly failure?: ErrorObject;
  readonly cancellation_reason?: string;
}

export type PolicyType =
  | "access"
  | "evidence"
  | "case"
  | "job"
  | "device"
  | "sandbox"
  | "update"
  | "build"
  | "export"
  | "retention"
  | "approval"
  | "ai_permission"
  | "administrative";

export type PolicyEffect = "allow" | "deny" | "require_approval";

export type PolicyLifecycle =
  "draft" | "active" | "suspended" | "expired" | "revoked" | "archived";

/** Policy SSOT: subject/resource are Prompt 07 selectors. */
export interface Policy extends EntityEnvelope {
  readonly entity_type: "policy";
  readonly lifecycle_state: PolicyLifecycle;
  readonly policy_type: PolicyType;
  /** Subject selector (Prompt 07 subject_selector). */
  readonly subject: string;
  readonly action: string;
  /** Resource selector (Prompt 07 resource_selector). */
  readonly resource: string;
  readonly effect: PolicyEffect;
  readonly conditions: Readonly<Record<string, unknown>>;
  readonly priority: number;
  readonly version: string;
  readonly created_by: string;
  readonly obligations?: readonly Readonly<Record<string, unknown>>[];
  readonly approval_requirement?: Readonly<Record<string, unknown>>;
  readonly valid_from?: Rfc3339Utc;
  readonly expires_at?: Rfc3339Utc;
  readonly reason?: string;
}

export type DomainEntity =
  Artifact | Evidence | Detection | TimelineEvent | Case | Device | Update | Job | Policy;

export type EntityTypeName = DomainEntity["entity_type"];
