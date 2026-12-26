/** HideEyeSaw intake / quarantine types — aligned with intake schemas and core/artifact-intake. */

export type IntakeLifecycleState =
  | "received"
  | "preflight"
  | "hashing"
  | "type_detected"
  | "validating"
  | "parsing"
  | "manifest_generated"
  | "accepted"
  | "quarantined"
  | "rejected"
  | "failed";

export type QuarantineStatus = "none" | "pending" | "accepted_after_review" | "rejected";

export type QuarantineReason =
  | "unsupported_type"
  | "malformed_input"
  | "malformed_json"
  | "malformed_xml"
  | "malformed_csv"
  | "malformed_evtx"
  | "malformed_zip"
  | "invalid_encoding"
  | "hash_failure"
  | "size_limit_exceeded"
  | "entry_limit_exceeded"
  | "recursion_limit_exceeded"
  | "memory_limit_exceeded"
  | "processing_timeout"
  | "path_traversal"
  | "unsafe_symlink"
  | "special_file"
  | "unsafe_external_reference"
  | "external_entity_policy_violation"
  | "external_dtd_policy_violation"
  | "encrypted_archive"
  | "compression_bomb"
  | "type_mismatch"
  | "suspicious_structure"
  | "unauthorized_source"
  | "missing_provenance"
  | "integrity_failure"
  | "parser_failure";

export type QuarantineDataSource = "session_local" | "injected" | "empty_session";

export interface QuarantineSummary {
  readonly pendingCount: number;
  readonly acceptedAfterReviewCount: number;
  readonly rejectedCount: number;
  /** Limit/rule shown when a quarantine or rejection was limit-triggered. */
  readonly lastTriggeredLimit: string | null;
  readonly lastReason: QuarantineReason | null;
  /** Where the posture numbers came from — never imply live backend data when local. */
  readonly dataSource: QuarantineDataSource;
}

/** Safe empty-session quarantine posture for the Evidence page (explicitly local/empty). */
export const EMPTY_QUARANTINE_POSTURE: QuarantineSummary = {
  pendingCount: 0,
  acceptedAfterReviewCount: 0,
  rejectedCount: 0,
  lastTriggeredLimit: null,
  lastReason: null,
  dataSource: "empty_session",
};

/** Build a typed quarantine summary from injected session state (tests / future bindings). */
export function quarantineSummaryFromCounts(input: {
  readonly pendingCount: number;
  readonly acceptedAfterReviewCount: number;
  readonly rejectedCount: number;
  readonly lastTriggeredLimit?: string | null;
  readonly lastReason?: QuarantineReason | null;
  readonly dataSource?: Exclude<QuarantineDataSource, "empty_session">;
}): QuarantineSummary {
  return {
    pendingCount: input.pendingCount,
    acceptedAfterReviewCount: input.acceptedAfterReviewCount,
    rejectedCount: input.rejectedCount,
    lastTriggeredLimit: input.lastTriggeredLimit ?? null,
    lastReason: input.lastReason ?? null,
    dataSource: input.dataSource ?? "injected",
  };
}
