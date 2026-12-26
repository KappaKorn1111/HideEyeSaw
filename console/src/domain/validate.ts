/** Boundary validators for HideEyeSaw domain entities (Prompt 03). */

import type {
  Artifact,
  Case,
  Detection,
  Device,
  DomainEntity,
  EntityTypeName,
  Evidence,
  Job,
  Policy,
  TimelineEvent,
  Update,
} from "./types";
import { SCHEMA_VERSION } from "./types";

export class DomainValidationError extends Error {
  constructor(
    readonly path: string,
    message: string,
  ) {
    super(`${path}: ${message}`);
    this.name = "DomainValidationError";
  }
}

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

const SECRET_KEY_RE =
  /^(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)$/i;

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function field(obj: Record<string, unknown>, key: string): unknown {
  return obj[key];
}

function requireKeys(
  obj: Record<string, unknown>,
  keys: readonly string[],
  path: string,
): void {
  for (const key of keys) {
    if (!(key in obj)) {
      throw new DomainValidationError(path, `missing required field '${key}'`);
    }
  }
}

function rejectUnknown(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new DomainValidationError(path, `unknown field '${key}'`);
    }
  }
}

function assertUuid(value: unknown, path: string): string {
  if (typeof value !== "string" || !UUID_RE.test(value)) {
    throw new DomainValidationError(path, "must be an RFC 9562 UUID");
  }
  return value;
}

function assertTimestamp(value: unknown, path: string): string {
  if (typeof value !== "string" || !RFC3339_RE.test(value)) {
    throw new DomainValidationError(path, "must be RFC 3339 timestamp");
  }
  return value;
}

function assertSha256(value: unknown, path: string): string {
  if (typeof value !== "string" || !SHA256_RE.test(value)) {
    throw new DomainValidationError(path, "must be 64 lowercase hex SHA-256");
  }
  return value;
}

function assertConfidence(value: unknown, path: string): number {
  if (typeof value !== "number" || Number.isNaN(value) || value < 0 || value > 1) {
    throw new DomainValidationError(path, "confidence must be between 0.0 and 1.0");
  }
  return value;
}

function assertNonEmptyString(value: unknown, path: string, max = 8192): string {
  if (typeof value !== "string" || value.length < 1 || value.length > max) {
    throw new DomainValidationError(
      path,
      `must be a non-empty string (max ${String(max)})`,
    );
  }
  return value;
}

function assertEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string,
): T {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
    throw new DomainValidationError(path, `must be one of: ${allowed.join(", ")}`);
  }
  return value as T;
}

function assertLabels(value: unknown, path: string): Record<string, string> {
  if (!isObject(value)) {
    throw new DomainValidationError(path, "labels must be an object");
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(value)) {
    if (typeof v !== "string" || v.length < 1) {
      throw new DomainValidationError(
        `${path}.${k}`,
        "label values must be non-empty strings",
      );
    }
    out[k] = v;
  }
  return out;
}

function assertMetadata(value: unknown, path: string): Record<string, unknown> {
  if (!isObject(value)) {
    throw new DomainValidationError(path, "metadata must be an object");
  }
  for (const key of Object.keys(value)) {
    if (SECRET_KEY_RE.test(key)) {
      throw new DomainValidationError(
        path,
        `metadata must not contain secret key '${key}'`,
      );
    }
  }
  return value;
}

function assertProvenance(value: unknown, path: string): Evidence["provenance"] {
  if (!isObject(value)) {
    throw new DomainValidationError(path, "provenance must be an object");
  }
  requireKeys(value, ["source", "method", "recorded_at"], path);
  rejectUnknown(
    value,
    new Set(["source", "method", "recorded_at", "actor_id", "notes"]),
    path,
  );
  const actorId = field(value, "actor_id");
  const notes = field(value, "notes");
  return {
    source: assertNonEmptyString(field(value, "source"), `${path}.source`, 512),
    method: assertNonEmptyString(field(value, "method"), `${path}.method`, 256),
    recorded_at: assertTimestamp(field(value, "recorded_at"), `${path}.recorded_at`),
    ...(actorId !== undefined
      ? { actor_id: assertNonEmptyString(actorId, `${path}.actor_id`, 256) }
      : {}),
    ...(notes !== undefined
      ? { notes: assertNonEmptyString(notes, `${path}.notes`, 4096) }
      : {}),
  };
}

function assertEntityIdList(value: unknown, path: string): string[] {
  if (!Array.isArray(value)) {
    throw new DomainValidationError(path, "must be an array of entity IDs");
  }
  return value.map((item, index) => assertUuid(item, `${path}[${String(index)}]`));
}

const COMMON_KEYS = [
  "id",
  "entity_type",
  "schema_version",
  "created_at",
  "updated_at",
  "lifecycle_state",
  "labels",
  "metadata",
] as const;

function assertEnvelope(
  value: Record<string, unknown>,
  entityType: EntityTypeName,
  lifecycle: readonly string[],
  path: string,
): void {
  requireKeys(value, COMMON_KEYS, path);
  assertUuid(field(value, "id"), `${path}.id`);
  if (field(value, "entity_type") !== entityType) {
    throw new DomainValidationError(`${path}.entity_type`, `must be '${entityType}'`);
  }
  const schemaVersion = field(value, "schema_version");
  if (schemaVersion !== SCHEMA_VERSION) {
    throw new DomainValidationError(
      `${path}.schema_version`,
      `unsupported schema version '${String(schemaVersion)}'`,
    );
  }
  assertTimestamp(field(value, "created_at"), `${path}.created_at`);
  assertTimestamp(field(value, "updated_at"), `${path}.updated_at`);
  assertEnum(field(value, "lifecycle_state"), lifecycle, `${path}.lifecycle_state`);
  assertLabels(field(value, "labels"), `${path}.labels`);
  assertMetadata(field(value, "metadata"), `${path}.metadata`);
}

export function validateArtifact(input: unknown): Artifact {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "artifact must be an object");
  }
  const allowed = new Set([
    ...COMMON_KEYS,
    "artifact_type",
    "media_type",
    "filename",
    "size_bytes",
    "sha256",
    "source_type",
    "source_reference",
    "acquired_at",
    "storage_reference",
    "provenance",
  ]);
  rejectUnknown(input, allowed, "artifact");
  assertEnvelope(
    input,
    "artifact",
    ["imported", "validated", "quarantined", "sealed", "rejected", "archived"],
    "artifact",
  );
  requireKeys(
    input,
    [
      "artifact_type",
      "media_type",
      "filename",
      "size_bytes",
      "sha256",
      "source_type",
      "source_reference",
      "acquired_at",
      "storage_reference",
      "provenance",
    ],
    "artifact",
  );
  const sizeBytes = field(input, "size_bytes");
  if (typeof sizeBytes !== "number" || !Number.isInteger(sizeBytes) || sizeBytes < 0) {
    throw new DomainValidationError(
      "artifact.size_bytes",
      "must be a non-negative integer",
    );
  }
  assertSha256(field(input, "sha256"), "artifact.sha256");
  assertProvenance(field(input, "provenance"), "artifact.provenance");
  return input as unknown as Artifact;
}

export function validateEvidence(input: unknown): Evidence {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "evidence must be an object");
  }
  const allowed = new Set([
    ...COMMON_KEYS,
    "artifact_id",
    "evidence_type",
    "location",
    "observed_at",
    "observation",
    "provenance",
    "confidence",
    "case_id",
    "related_entity_ids",
    "source_record_id",
    "content_digest",
    "redaction_status",
    "supersedes_id",
    "correction_reason",
    "sealed_at",
    "sealed_record_hash",
    "previous_seal_hash",
  ]);
  rejectUnknown(input, allowed, "evidence");
  assertEnvelope(
    input,
    "evidence",
    ["observed", "reviewed", "sealed", "rejected", "archived"],
    "evidence",
  );
  requireKeys(
    input,
    [
      "artifact_id",
      "evidence_type",
      "location",
      "observed_at",
      "observation",
      "provenance",
      "confidence",
    ],
    "evidence",
  );
  assertUuid(field(input, "artifact_id"), "evidence.artifact_id");
  assertConfidence(field(input, "confidence"), "evidence.confidence");
  assertProvenance(field(input, "provenance"), "evidence.provenance");
  if (field(input, "lifecycle_state") === "sealed") {
    if (
      field(input, "sealed_at") === undefined ||
      field(input, "sealed_record_hash") === undefined
    ) {
      throw new DomainValidationError(
        "evidence",
        "sealed evidence requires sealed_at and sealed_record_hash",
      );
    }
    assertTimestamp(field(input, "sealed_at"), "evidence.sealed_at");
    assertSha256(field(input, "sealed_record_hash"), "evidence.sealed_record_hash");
  }
  return input as unknown as Evidence;
}

export function validateDetection(input: unknown): Detection {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "detection must be an object");
  }
  const allowed = new Set([
    ...COMMON_KEYS,
    "rule_id",
    "rule_version",
    "source_artifact_ids",
    "evidence_ids",
    "detection_type",
    "severity",
    "confidence",
    "title",
    "explanation",
    "analyst_decision",
  ]);
  rejectUnknown(input, allowed, "detection");
  assertEnvelope(
    input,
    "detection",
    ["new", "triaged", "confirmed", "false_positive", "dismissed", "archived"],
    "detection",
  );
  const sourceArtifacts = assertEntityIdList(
    field(input, "source_artifact_ids") ?? [],
    "detection.source_artifact_ids",
  );
  const evidenceIds = assertEntityIdList(
    field(input, "evidence_ids") ?? [],
    "detection.evidence_ids",
  );
  if (sourceArtifacts.length < 1 && evidenceIds.length < 1) {
    throw new DomainValidationError(
      "detection",
      "must reference at least one source artifact or evidence record",
    );
  }
  assertConfidence(field(input, "confidence"), "detection.confidence");
  return input as unknown as Detection;
}

export function validateTimelineEvent(input: unknown): TimelineEvent {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "timeline_event must be an object");
  }
  rejectUnknown(
    input,
    new Set([
      ...COMMON_KEYS,
      "event_type",
      "observed_at",
      "timestamp_quality",
      "source_reference",
      "description",
      "related_entity_ids",
      "confidence",
      "source_timestamp_raw",
      "case_id",
    ]),
    "timeline_event",
  );
  assertEnvelope(
    input,
    "timeline_event",
    ["recorded", "reviewed", "published", "archived"],
    "timeline_event",
  );
  assertConfidence(field(input, "confidence"), "timeline_event.confidence");
  return input as unknown as TimelineEvent;
}

export function validateCase(input: unknown): Case {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "case must be an object");
  }
  rejectUnknown(
    input,
    new Set([
      ...COMMON_KEYS,
      "title",
      "description",
      "case_type",
      "priority",
      "scope",
      "owner_reference",
      "artifact_ids",
      "evidence_ids",
      "detection_ids",
      "timeline_event_ids",
      "closure_reason",
      "notes",
    ]),
    "case",
  );
  assertEnvelope(
    input,
    "case",
    ["draft", "open", "triage", "investigating", "review", "closed", "archived"],
    "case",
  );
  if (
    field(input, "lifecycle_state") === "closed" &&
    typeof field(input, "closure_reason") !== "string"
  ) {
    throw new DomainValidationError(
      "case.closure_reason",
      "required when closing a case",
    );
  }
  return input as unknown as Case;
}

export function validateDevice(input: unknown): Device {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "device must be an object");
  }
  rejectUnknown(
    input,
    new Set([
      ...COMMON_KEYS,
      "device_identifier",
      "device_type",
      "hardware_family",
      "hardware_revision",
      "architecture",
      "firmware_version",
      "operating_system_version",
      "capabilities",
      "trust_state",
      "firmware_artifact_id",
    ]),
    "device",
  );
  assertEnvelope(
    input,
    "device",
    ["unknown", "unverified", "verified", "quarantined", "revoked", "retired"],
    "device",
  );
  return input as unknown as Device;
}

export function validateUpdate(input: unknown): Update {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "update must be an object");
  }
  rejectUnknown(
    input,
    new Set([
      ...COMMON_KEYS,
      "package_version",
      "package_type",
      "target_device_family",
      "compatible_hardware_revisions",
      "artifact_ids",
      "package_sha256",
      "signature_metadata",
      "release_notes",
      "rollback_policy",
      "failure",
      "downgrade_permitted",
    ]),
    "update",
  );
  assertEnvelope(
    input,
    "update",
    [
      "draft",
      "built",
      "signed",
      "verified",
      "staged",
      "installing",
      "healthy",
      "failed",
      "rolled_back",
      "rejected",
      "revoked",
    ],
    "update",
  );
  assertSha256(field(input, "package_sha256"), "update.package_sha256");
  return input as unknown as Update;
}

export function validateJob(input: unknown): Job {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "job must be an object");
  }
  rejectUnknown(
    input,
    new Set([
      ...COMMON_KEYS,
      "job_type",
      "input_entity_ids",
      "output_entity_ids",
      "requested_by",
      "priority",
      "attempt_count",
      "resource_limits",
      "started_at",
      "completed_at",
      "failure",
      "cancellation_reason",
    ]),
    "job",
  );
  assertEnvelope(
    input,
    "job",
    ["queued", "running", "succeeded", "failed", "cancelled", "timed_out", "blocked"],
    "job",
  );
  const attemptCount = field(input, "attempt_count");
  if (typeof attemptCount !== "number" || attemptCount < 0) {
    throw new DomainValidationError(
      "job.attempt_count",
      "must be a non-negative integer",
    );
  }
  return input as unknown as Job;
}

export function validatePolicy(input: unknown): Policy {
  if (!isObject(input)) {
    throw new DomainValidationError("$", "policy must be an object");
  }
  rejectUnknown(
    input,
    new Set([
      ...COMMON_KEYS,
      "policy_type",
      "subject",
      "action",
      "resource",
      "effect",
      "conditions",
      "priority",
      "version",
      "created_by",
      "expires_at",
    ]),
    "policy",
  );
  assertEnvelope(
    input,
    "policy",
    ["draft", "active", "expired", "revoked", "archived"],
    "policy",
  );
  assertEnum(
    field(input, "effect"),
    ["allow", "deny", "require_approval"] as const,
    "policy.effect",
  );
  return input as unknown as Policy;
}

export function validateEntity(entityType: EntityTypeName, input: unknown): DomainEntity {
  switch (entityType) {
    case "artifact":
      return validateArtifact(input);
    case "evidence":
      return validateEvidence(input);
    case "detection":
      return validateDetection(input);
    case "timeline_event":
      return validateTimelineEvent(input);
    case "case":
      return validateCase(input);
    case "device":
      return validateDevice(input);
    case "update":
      return validateUpdate(input);
    case "job":
      return validateJob(input);
    case "policy":
      return validatePolicy(input);
    default: {
      const _exhaustive: never = entityType;
      throw new DomainValidationError(
        "$",
        `unsupported entity type '${String(_exhaustive)}'`,
      );
    }
  }
}

/** Parse JSON text and reject malformed payloads at the API boundary. */
export function parseJsonStrict(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new DomainValidationError("$", "malformed JSON");
  }
}
