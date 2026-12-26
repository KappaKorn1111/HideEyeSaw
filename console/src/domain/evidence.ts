/** Evidence sealing and immutable correction helpers (application boundary). */

import { sha256Canonical } from "./canonical";
import { assertEvidenceTransition } from "./lifecycle";
import type { AuditMetadata, Evidence, EntityId, Rfc3339Utc } from "./types";
import { DomainValidationError } from "./validate";

export class SealedEvidenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SealedEvidenceError";
  }
}

export interface EvidenceAuditLog {
  readonly events: AuditMetadata[];
  record(event: AuditMetadata): void;
}

export function createMemoryAuditLog(): EvidenceAuditLog {
  const events: AuditMetadata[] = [];
  return {
    events,
    record(event: AuditMetadata) {
      events.push(event);
    },
  };
}

function nowUtc(): Rfc3339Utc {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Fields hashed for sealed evidence integrity. */
function sealPayload(evidence: Evidence, sealedAt: Rfc3339Utc): Record<string, unknown> {
  return {
    id: evidence.id,
    entity_type: evidence.entity_type,
    schema_version: evidence.schema_version,
    created_at: evidence.created_at,
    updated_at: sealedAt,
    lifecycle_state: "sealed",
    labels: evidence.labels,
    metadata: evidence.metadata,
    artifact_id: evidence.artifact_id,
    evidence_type: evidence.evidence_type,
    location: evidence.location,
    observed_at: evidence.observed_at,
    observation: evidence.observation,
    provenance: evidence.provenance,
    confidence: evidence.confidence,
    case_id: evidence.case_id,
    related_entity_ids: evidence.related_entity_ids,
    source_record_id: evidence.source_record_id,
    content_digest: evidence.content_digest,
    redaction_status: evidence.redaction_status,
    supersedes_id: evidence.supersedes_id,
    correction_reason: evidence.correction_reason,
    sealed_at: sealedAt,
    previous_seal_hash: evidence.previous_seal_hash,
  };
}

export async function sealEvidence(
  evidence: Evidence,
  actorId: string,
  audit: EvidenceAuditLog,
  sealedAt: Rfc3339Utc = nowUtc(),
): Promise<Evidence> {
  if (evidence.lifecycle_state === "sealed") {
    audit.record({
      actor_id: actorId,
      action: "evidence.seal",
      occurred_at: nowUtc(),
      outcome: "denied",
      reason: "already sealed",
    });
    throw new SealedEvidenceError("evidence is already sealed");
  }
  assertEvidenceTransition(evidence.lifecycle_state, "sealed");
  const payload = sealPayload(evidence, sealedAt);
  const sealedRecordHash = await sha256Canonical(payload);
  const sealed: Evidence = {
    ...evidence,
    lifecycle_state: "sealed",
    updated_at: sealedAt,
    sealed_at: sealedAt,
    sealed_record_hash: sealedRecordHash,
    ...(evidence.sealed_record_hash
      ? { previous_seal_hash: evidence.sealed_record_hash }
      : {}),
  };
  audit.record({
    actor_id: actorId,
    action: "evidence.seal",
    occurred_at: sealedAt,
    outcome: "allowed",
  });
  return sealed;
}

export function assertSealedImmutable(
  evidence: Evidence,
  action: "mutate" | "delete",
  actorId: string,
  audit: EvidenceAuditLog,
): void {
  if (evidence.lifecycle_state !== "sealed") {
    return;
  }
  audit.record({
    actor_id: actorId,
    action: action === "mutate" ? "evidence.mutate" : "evidence.delete",
    occurred_at: nowUtc(),
    outcome: "denied",
    reason: "sealed evidence is immutable",
  });
  throw new SealedEvidenceError(
    `sealed evidence cannot be ${action === "mutate" ? "mutated" : "deleted"}`,
  );
}

/** Create a correction record without mutating the sealed original. */
export function buildCorrectionRecord(
  original: Evidence,
  newId: EntityId,
  correctionReason: string,
  observation: Evidence["observation"],
  actorId: string,
  audit: EvidenceAuditLog,
  createdAt: Rfc3339Utc = nowUtc(),
): Evidence {
  if (original.lifecycle_state !== "sealed") {
    throw new DomainValidationError(
      "evidence",
      "corrections require a sealed original record",
    );
  }
  if (!correctionReason.trim()) {
    throw new DomainValidationError("evidence.correction_reason", "must be non-empty");
  }
  const priorSealHash = original.sealed_record_hash;
  const withoutSeal: Omit<
    Evidence,
    "sealed_at" | "sealed_record_hash" | "previous_seal_hash"
  > &
    Partial<Pick<Evidence, "previous_seal_hash">> = {
    id: original.id,
    entity_type: original.entity_type,
    schema_version: original.schema_version,
    created_at: original.created_at,
    updated_at: original.updated_at,
    lifecycle_state: original.lifecycle_state,
    labels: original.labels,
    metadata: original.metadata,
    artifact_id: original.artifact_id,
    evidence_type: original.evidence_type,
    location: original.location,
    observed_at: original.observed_at,
    observation: original.observation,
    provenance: original.provenance,
    confidence: original.confidence,
    ...(original.case_id ? { case_id: original.case_id } : {}),
    ...(original.related_entity_ids
      ? { related_entity_ids: original.related_entity_ids }
      : {}),
    ...(original.source_record_id ? { source_record_id: original.source_record_id } : {}),
    ...(original.content_digest ? { content_digest: original.content_digest } : {}),
    ...(original.redaction_status ? { redaction_status: original.redaction_status } : {}),
    ...(original.supersedes_id ? { supersedes_id: original.supersedes_id } : {}),
    ...(original.correction_reason
      ? { correction_reason: original.correction_reason }
      : {}),
  };
  const correction: Evidence = {
    ...withoutSeal,
    id: newId,
    lifecycle_state: "observed",
    created_at: createdAt,
    updated_at: createdAt,
    observation,
    supersedes_id: original.id,
    correction_reason: correctionReason,
    ...(typeof priorSealHash === "string" ? { previous_seal_hash: priorSealHash } : {}),
    provenance: {
      ...original.provenance,
      method: "correction",
      recorded_at: createdAt,
      actor_id: actorId,
      notes: correctionReason,
    },
  };
  audit.record({
    actor_id: actorId,
    action: "evidence.correct",
    occurred_at: createdAt,
    outcome: "allowed",
    reason: `supersedes ${original.id}`,
  });
  return correction;
}
