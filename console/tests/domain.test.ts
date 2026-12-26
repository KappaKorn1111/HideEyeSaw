import { describe, expect, it } from "vitest";
import {
  DEFENSIVE_BOUNDARIES,
  FORTRESS_GATES,
  OPERATING_LOOP,
  buildConsoleSnapshot,
  isHighImpactStage,
} from "../src/domain";

describe("HideEyeSaw console domain", () => {
  it("exposes the Prompt 01 operating loop order", () => {
    expect(OPERATING_LOOP[0]).toBe("Collect");
    expect(OPERATING_LOOP[OPERATING_LOOP.length - 1]).toBe("Recover");
    expect(OPERATING_LOOP).toHaveLength(11);
  });

  it("marks remediation/update/recover as high-impact", () => {
    expect(isHighImpactStage("Remediate")).toBe(true);
    expect(isHighImpactStage("Update")).toBe(true);
    expect(isHighImpactStage("Recover")).toBe(true);
    expect(isHighImpactStage("Analyze")).toBe(false);
  });

  it("builds a typed console snapshot with fortress enforcement", () => {
    const snapshot = buildConsoleSnapshot({
      currentStage: "Review",
      status: "awaiting_approval",
      jobId: "job-1",
    });
    expect(snapshot.productName).toBe("HideEyeSaw");
    expect(snapshot.boundaries).toEqual([...DEFENSIVE_BOUNDARIES]);
    expect(snapshot.fortress.totalGates).toBe(FORTRESS_GATES.length);
    expect(snapshot.fortress.blockingOnFailure).toBe(true);
  });
});
