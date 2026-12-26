/**
 * Centralized HideEyeSaw status mapping.
 * Color is never the sole signal — every status has a text label and description.
 */

export type StatusValue =
  | "healthy"
  | "verified"
  | "informational"
  | "pending"
  | "warning"
  | "blocked"
  | "failed"
  | "offline"
  | "unknown"
  | "requires_review";

export type StatusSeverity = "info" | "success" | "warning" | "danger" | "neutral";

export type StatusVisualToken = "info" | "success" | "warning" | "danger" | "neutral";

export type StatusIcon =
  | "check"
  | "shield"
  | "info"
  | "clock"
  | "alert"
  | "ban"
  | "x"
  | "offline"
  | "question"
  | "review";

export interface StatusDefinition {
  readonly value: StatusValue;
  readonly label: string;
  readonly description: string;
  readonly visualToken: StatusVisualToken;
  readonly icon: StatusIcon;
  readonly severity: StatusSeverity;
  /** Prefer polite live region announcements for transitions into these states. */
  readonly announceChanges: boolean;
}

export const STATUS_MAP: Readonly<Record<StatusValue, StatusDefinition>> = {
  healthy: {
    value: "healthy",
    label: "Healthy",
    description: "Component is operating within expected parameters.",
    visualToken: "success",
    icon: "check",
    severity: "success",
    announceChanges: false,
  },
  verified: {
    value: "verified",
    label: "Verified",
    description: "Integrity and provenance checks passed.",
    visualToken: "info",
    icon: "shield",
    severity: "success",
    announceChanges: false,
  },
  informational: {
    value: "informational",
    label: "Informational",
    description: "Status update that does not require immediate action.",
    visualToken: "info",
    icon: "info",
    severity: "info",
    announceChanges: false,
  },
  pending: {
    value: "pending",
    label: "Pending",
    description: "Operation is queued or awaiting completion.",
    visualToken: "neutral",
    icon: "clock",
    severity: "neutral",
    announceChanges: false,
  },
  warning: {
    value: "warning",
    label: "Warning",
    description: "Attention required; operation may proceed with caution.",
    visualToken: "warning",
    icon: "alert",
    severity: "warning",
    announceChanges: true,
  },
  blocked: {
    value: "blocked",
    label: "Blocked",
    description: "Operation cannot proceed until a blocking condition is cleared.",
    visualToken: "danger",
    icon: "ban",
    severity: "danger",
    announceChanges: true,
  },
  failed: {
    value: "failed",
    label: "Failed",
    description: "Operation failed. Review the error details and retry if safe.",
    visualToken: "danger",
    icon: "x",
    severity: "danger",
    announceChanges: true,
  },
  offline: {
    value: "offline",
    label: "Offline",
    description:
      "Console is offline. Local review remains available; remote actions are disabled.",
    visualToken: "neutral",
    icon: "offline",
    severity: "warning",
    announceChanges: true,
  },
  unknown: {
    value: "unknown",
    label: "Unknown",
    description: "Status could not be determined from available data.",
    visualToken: "neutral",
    icon: "question",
    severity: "neutral",
    announceChanges: false,
  },
  requires_review: {
    value: "requires_review",
    label: "Requires review",
    description: "Human review is required before further action.",
    visualToken: "warning",
    icon: "review",
    severity: "warning",
    announceChanges: true,
  },
} as const;

export const STATUS_VALUES = Object.keys(STATUS_MAP) as StatusValue[];

export function getStatusDefinition(value: StatusValue): StatusDefinition {
  return STATUS_MAP[value];
}

export function isStatusValue(value: string): value is StatusValue {
  return Object.prototype.hasOwnProperty.call(STATUS_MAP, value);
}
