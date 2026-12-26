/** HideEyeSaw vault supporting types — aligned with vault schemas and core/vault. */

export type VaultLifecycle =
  | "received"
  | "hashing"
  | "validating"
  | "stored"
  | "verified"
  | "duplicate"
  | "quarantined"
  | "sealed"
  | "archived"
  | "rejected";

export type IntegrityStatus =
  | "missing"
  | "pending"
  | "calculated"
  | "verified"
  | "mismatch"
  | "failed"
  | "quarantined";

export type DuplicateState =
  "unique" | "exact_duplicate" | "possible_duplicate" | "conflict" | "unresolved";

export type EncryptionMode = "required" | "optional" | "disabled_for_synthetic_fixtures";

export type ChainEventType =
  | "created"
  | "received"
  | "imported"
  | "hashed"
  | "validated"
  | "stored"
  | "verified"
  | "duplicate_detected"
  | "accessed"
  | "exported"
  | "annotated"
  | "sealed"
  | "quarantined"
  | "released"
  | "archived"
  | "integrity_check_passed"
  | "integrity_check_failed"
  | "retrieval_failed"
  | "mutation_rejected"
  | "deletion_rejected"
  | "retention_action"
  | "rejected"
  | "lifecycle_transition";

export interface VaultInspectionSummary {
  readonly initialized: boolean;
  readonly artifactCount: number;
  readonly evidenceCount: number;
  readonly blobCount: number;
  readonly incompleteIngestCount: number;
  readonly encryptionMode: EncryptionMode;
  readonly encryptionRequired: boolean;
}

/** Safe empty-session vault posture for the Evidence page. */
export const EMPTY_VAULT_POSTURE: VaultInspectionSummary = {
  initialized: false,
  artifactCount: 0,
  evidenceCount: 0,
  blobCount: 0,
  incompleteIngestCount: 0,
  encryptionMode: "required",
  encryptionRequired: true,
};
