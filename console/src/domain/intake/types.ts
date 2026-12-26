/** HideEyeSaw intake types, aligned with the intake schemas and core/artifact-intake. */

export const QUARANTINE_REASONS = [
  "unsupported_type",
  "malformed_input",
  "malformed_json",
  "malformed_xml",
  "malformed_csv",
  "malformed_evtx",
  "malformed_zip",
  "invalid_encoding",
  "hash_failure",
  "size_limit_exceeded",
  "entry_limit_exceeded",
  "recursion_limit_exceeded",
  "memory_limit_exceeded",
  "processing_timeout",
  "path_traversal",
  "unsafe_symlink",
  "special_file",
  "unsafe_external_reference",
  "external_entity_policy_violation",
  "external_dtd_policy_violation",
  "encrypted_archive",
  "compression_bomb",
  "type_mismatch",
  "suspicious_structure",
  "unauthorized_source",
  "missing_provenance",
  "integrity_failure",
  "parser_failure",
  "parser_resource_limit",
] as const;

export type QuarantineReason = (typeof QUARANTINE_REASONS)[number];

export const REVIEW_STATUSES = ["pending", "accepted_after_review", "rejected"] as const;

/** For an intake that was refused before storage, "rejected" means there is no content held. */
export type ReviewStatus = (typeof REVIEW_STATUSES)[number];

/** One quarantined or rejected input. */
export interface RefusedInput {
  /** Quarantine id, or null when no content was kept. */
  readonly quarantineId: string | null;
  readonly source: string;
  readonly reason: QuarantineReason;
  /** Limit that caused the refusal, or null when no limit was involved. */
  readonly limit: string | null;
  readonly status: ReviewStatus;
}

export const FINAL_STATES = ["accepted", "quarantined", "rejected", "failed"] as const;

/** What an operator loaded: a full quarantine report, or the outcome of one intake. */
export interface QuarantineView {
  readonly kind: "quarantine_report" | "intake_outcome";
  readonly recordedAt: string;
  /** How a single intake ended; null for a quarantine report. */
  readonly outcome: (typeof FINAL_STATES)[number] | null;
  readonly pendingCount: number;
  readonly acceptedAfterReviewCount: number;
  readonly rejectedCount: number;
  readonly refused: readonly RefusedInput[];
}
