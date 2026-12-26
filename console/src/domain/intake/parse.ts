import { DomainValidationError } from "../validate";
import { SCHEMA_VERSION } from "../types";
import {
  FINAL_STATES,
  QUARANTINE_REASONS,
  REVIEW_STATUSES,
  type QuarantineView,
  type RefusedInput,
} from "./types";

type Fields = Record<string, unknown>;

function object(value: unknown, path: string): Fields {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new DomainValidationError(path, "must be an object");
  }
  return value as Fields;
}

function list(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) {
    throw new DomainValidationError(path, "must be an array");
  }
  return value;
}

function text(value: unknown, path: string): string {
  if (typeof value !== "string" || value.length > 4096) {
    throw new DomainValidationError(path, "must be a string of at most 4096 characters");
  }
  return value;
}

function optionalText(value: unknown, path: string): string | null {
  return value === undefined ? null : text(value, path);
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[], path: string): T {
  const match = allowed.find((item) => item === value);
  if (match === undefined) {
    throw new DomainValidationError(path, "has an unsupported value");
  }
  return match;
}

function version(value: Fields, path: string): void {
  if (value["schema_version"] !== SCHEMA_VERSION) {
    throw new DomainValidationError(`${path}.schema_version`, "is not supported");
  }
}

function countBy(refused: readonly RefusedInput[]) {
  const count = (status: RefusedInput["status"]) =>
    refused.filter((item) => item.status === status).length;
  return {
    pendingCount: count("pending"),
    acceptedAfterReviewCount: count("accepted_after_review"),
    rejectedCount: count("rejected"),
  };
}

function parseReport(report: Fields): QuarantineView {
  version(report, "report");
  const refused = list(report["records"], "report.records").map((entry, index) => {
    const path = `report.records[${String(index)}]`;
    const record = object(entry, path);
    return {
      quarantineId: text(record["quarantine_id"], `${path}.quarantine_id`),
      source: text(
        record["original_source_reference"],
        `${path}.original_source_reference`,
      ),
      reason: oneOf(
        record["quarantine_reason"],
        QUARANTINE_REASONS,
        `${path}.quarantine_reason`,
      ),
      limit: optionalText(record["triggered_rule"], `${path}.triggered_rule`),
      status: oneOf(record["review_status"], REVIEW_STATUSES, `${path}.review_status`),
    };
  });
  const counts = countBy(refused);
  if (
    report["pending_count"] !== counts.pendingCount ||
    report["accepted_after_review_count"] !== counts.acceptedAfterReviewCount ||
    report["rejected_count"] !== counts.rejectedCount
  ) {
    throw new DomainValidationError("report", "counts do not match its records");
  }
  return {
    kind: "quarantine_report",
    recordedAt: text(report["generated_at"], "report.generated_at"),
    outcome: null,
    ...counts,
    refused,
  };
}

function refusal(value: Fields, source: string, path: string): RefusedInput[] {
  if (value["quarantine_reason"] === undefined) {
    return [];
  }
  return [
    {
      quarantineId: optionalText(value["quarantine_id"], `${path}.quarantine_id`),
      source,
      reason: oneOf(
        value["quarantine_reason"],
        QUARANTINE_REASONS,
        `${path}.quarantine_reason`,
      ),
      limit: optionalText(value["triggered_limit"], `${path}.triggered_limit`),
      status: oneOf(
        value["quarantine_status"],
        ["pending", "rejected"],
        `${path}.quarantine_status`,
      ),
    },
  ];
}

function parseOutcome(output: Fields): QuarantineView {
  const result = object(output["result"], "result");
  version(result, "result");
  const manifest = object(output["manifest"], "manifest");
  const source = text(result["source_reference"], "result.source_reference");
  const refused = [
    ...refusal(result, source, "result"),
    ...list(manifest["child_entries"], "manifest.child_entries").flatMap(
      (entry, index) => {
        const path = `manifest.child_entries[${String(index)}]`;
        const child = object(entry, path);
        const member = text(
          child["normalized_member_path"],
          `${path}.normalized_member_path`,
        );
        return refusal(child, `${source}/${member}`, path);
      },
    ),
  ];
  return {
    kind: "intake_outcome",
    recordedAt: text(result["intake_timestamp"], "result.intake_timestamp"),
    outcome: oneOf(result["lifecycle_state"], FINAL_STATES, "result.lifecycle_state"),
    ...countBy(refused),
    refused,
  };
}

/** Read the JSON printed by `hideeyesaw-intake` for `list_quarantine` or `intake_artifact`. */
export function parseIntakeOutput(input: unknown): QuarantineView {
  const envelope = object(input, "$");
  if (envelope["ok"] !== true) {
    throw new DomainValidationError("$", "is not the output of a successful command");
  }
  const result = object(envelope["result"], "$.result");
  switch (envelope["command"]) {
    case "list_quarantine":
      return parseReport(result);
    case "intake_artifact":
      return parseOutcome(result);
    default:
      throw new DomainValidationError("$.command", "is not an intake output command");
  }
}
