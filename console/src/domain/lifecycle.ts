/** Lifecycle transition tables for HideEyeSaw domain entities. */

import type {
  ArtifactLifecycle,
  CaseLifecycle,
  DetectionLifecycle,
  DeviceLifecycle,
  EvidenceLifecycle,
  JobLifecycle,
  PolicyLifecycle,
  TimelineEventLifecycle,
  UpdateLifecycle,
} from "./types";

export class LifecycleTransitionError extends Error {
  constructor(
    readonly entityType: string,
    readonly from: string,
    readonly to: string,
  ) {
    super(`invalid ${entityType} lifecycle transition: ${from} -> ${to}`);
    this.name = "LifecycleTransitionError";
  }
}

function allows(
  table: Readonly<Record<string, readonly string[]>>,
  from: string,
  to: string,
): boolean {
  return (table[from] ?? []).includes(to);
}

export const ARTIFACT_TRANSITIONS: Readonly<
  Record<ArtifactLifecycle, readonly ArtifactLifecycle[]>
> = {
  imported: ["validated"],
  validated: ["quarantined", "sealed"],
  quarantined: ["rejected"],
  sealed: ["archived"],
  rejected: [],
  archived: [],
};

export const EVIDENCE_TRANSITIONS: Readonly<
  Record<EvidenceLifecycle, readonly EvidenceLifecycle[]>
> = {
  observed: ["reviewed", "rejected"],
  reviewed: ["sealed"],
  sealed: ["archived"],
  rejected: [],
  archived: [],
};

export const DETECTION_TRANSITIONS: Readonly<
  Record<DetectionLifecycle, readonly DetectionLifecycle[]>
> = {
  new: ["triaged"],
  triaged: ["confirmed", "false_positive"],
  confirmed: ["dismissed"],
  false_positive: ["archived"],
  dismissed: ["archived"],
  archived: [],
};

export const TIMELINE_TRANSITIONS: Readonly<
  Record<TimelineEventLifecycle, readonly TimelineEventLifecycle[]>
> = {
  recorded: ["reviewed"],
  reviewed: ["published"],
  published: ["archived"],
  archived: [],
};

export const CASE_TRANSITIONS: Readonly<Record<CaseLifecycle, readonly CaseLifecycle[]>> =
  {
    draft: ["open"],
    open: ["triage"],
    triage: ["investigating"],
    investigating: ["review"],
    review: ["closed"],
    closed: ["archived"],
    archived: [],
  };

export const DEVICE_TRANSITIONS: Readonly<
  Record<DeviceLifecycle, readonly DeviceLifecycle[]>
> = {
  unknown: ["unverified"],
  unverified: ["verified"],
  verified: ["quarantined", "revoked"],
  quarantined: ["verified"],
  revoked: ["retired"],
  retired: [],
};

export const UPDATE_TRANSITIONS: Readonly<
  Record<UpdateLifecycle, readonly UpdateLifecycle[]>
> = {
  draft: ["built"],
  built: ["signed"],
  signed: ["verified"],
  verified: ["staged", "rejected", "revoked"],
  staged: ["installing", "revoked"],
  installing: ["healthy", "failed"],
  healthy: ["revoked"],
  failed: ["rolled_back", "revoked"],
  rolled_back: ["revoked"],
  rejected: ["revoked"],
  revoked: [],
};

export const JOB_TRANSITIONS: Readonly<Record<JobLifecycle, readonly JobLifecycle[]>> = {
  queued: ["running"],
  running: ["succeeded", "failed", "cancelled", "timed_out"],
  blocked: ["queued"],
  succeeded: [],
  failed: [],
  cancelled: [],
  timed_out: [],
};

export const POLICY_TRANSITIONS: Readonly<
  Record<PolicyLifecycle, readonly PolicyLifecycle[]>
> = {
  draft: ["active"],
  active: ["suspended", "expired", "revoked"],
  suspended: ["active", "revoked"],
  expired: ["archived"],
  revoked: ["archived"],
  archived: [],
};

export function assertArtifactTransition(
  from: ArtifactLifecycle,
  to: ArtifactLifecycle,
): void {
  if (!allows(ARTIFACT_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("artifact", from, to);
  }
}

export function assertEvidenceTransition(
  from: EvidenceLifecycle,
  to: EvidenceLifecycle,
): void {
  if (!allows(EVIDENCE_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("evidence", from, to);
  }
}

export function assertDetectionTransition(
  from: DetectionLifecycle,
  to: DetectionLifecycle,
): void {
  if (!allows(DETECTION_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("detection", from, to);
  }
}

export function assertTimelineTransition(
  from: TimelineEventLifecycle,
  to: TimelineEventLifecycle,
): void {
  if (!allows(TIMELINE_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("timeline_event", from, to);
  }
}

export function assertCaseTransition(from: CaseLifecycle, to: CaseLifecycle): void {
  if (!allows(CASE_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("case", from, to);
  }
}

export function assertDeviceTransition(from: DeviceLifecycle, to: DeviceLifecycle): void {
  if (!allows(DEVICE_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("device", from, to);
  }
}

export function assertUpdateTransition(from: UpdateLifecycle, to: UpdateLifecycle): void {
  if (!allows(UPDATE_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("update", from, to);
  }
}

export function assertJobTransition(from: JobLifecycle, to: JobLifecycle): void {
  if (!allows(JOB_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("job", from, to);
  }
}

export function assertPolicyTransition(from: PolicyLifecycle, to: PolicyLifecycle): void {
  if (!allows(POLICY_TRANSITIONS, from, to)) {
    throw new LifecycleTransitionError("policy", from, to);
  }
}
