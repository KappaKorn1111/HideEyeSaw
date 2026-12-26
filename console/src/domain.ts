/** Domain models shared by the HideEyeSaw operator console shell. */

export const OPERATING_LOOP = [
  "Collect",
  "Hash and preserve",
  "Normalize",
  "Analyze",
  "Detect",
  "Score",
  "Review",
  "Remediate",
  "Update",
  "Verify",
  "Recover",
] as const;

export type OperatingLoopStage = (typeof OPERATING_LOOP)[number];

export const DEFENSIVE_BOUNDARIES = [
  "Authorized defensive research and forensic analysis only",
  "Local-first evidence handling with privacy by default",
  "No offensive, credential-harvesting, or covert-surveillance capability",
  "AI assistance without autonomous authority",
  "Human approval required for high-impact remediation and updates",
  "Signed and verified updates with fail-safe rollback",
] as const;

export const FORTRESS_GATES = [
  "Reject unsigned firmware",
  "Reject invalid hashes",
  "Reject incompatible hardware",
  "Reject failed rollback capability",
  "Reject disabled sandbox isolation",
  "Reject AI self-approval",
  "Reject missing provenance",
  "Reject bypassed audit logging",
  "Reject prohibited capabilities",
] as const;

export type LoopStatus = "idle" | "running" | "awaiting_approval" | "blocked";

export interface OperatingLoopState {
  readonly currentStage: OperatingLoopStage;
  readonly status: LoopStatus;
  readonly jobId: string;
}

export interface FortressGateSummary {
  readonly totalGates: number;
  readonly enforcedGates: number;
  readonly blockingOnFailure: boolean;
}

export interface ConsoleSnapshot {
  readonly productName: "HideEyeSaw";
  readonly boundaries: readonly string[];
  readonly loop: OperatingLoopState;
  readonly fortress: FortressGateSummary;
}

export function buildConsoleSnapshot(loop: OperatingLoopState): ConsoleSnapshot {
  return {
    productName: "HideEyeSaw",
    boundaries: [...DEFENSIVE_BOUNDARIES],
    loop,
    fortress: {
      totalGates: FORTRESS_GATES.length,
      enforcedGates: FORTRESS_GATES.length,
      blockingOnFailure: true,
    },
  };
}

export function isHighImpactStage(stage: OperatingLoopStage): boolean {
  return stage === "Remediate" || stage === "Update" || stage === "Recover";
}

export * from "./domain/index";
