import { describe, expect, it } from "vitest";
import {
  assertArtifactTransition,
  assertCaseTransition,
  assertDetectionTransition,
  assertEvidenceTransition,
  assertJobTransition,
  assertPolicyTransition,
  assertSealedImmutable,
  buildCorrectionRecord,
  canonicalize,
  compareTimelineOrder,
  createMemoryAuditLog,
  DomainValidationError,
  LifecycleTransitionError,
  parseJsonStrict,
  sealEvidence,
  SealedEvidenceError,
  sha256Canonical,
  validateArtifact,
  validateDetection,
  validateEvidence,
  validateEntity,
} from "../../src/domain";
import type { Evidence } from "../../src/domain";

const SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ID = "018f1a2b-3c4d-7000-8000-000000000001";
const ID2 = "018f1a2b-3c4d-7000-8000-000000000002";

function base(entityType: string, lifecycle: string): Record<string, unknown> {
  return {
    id: ID,
    entity_type: entityType,
    schema_version: "1.0.0",
    created_at: "2024-06-01T12:00:00Z",
    updated_at: "2024-06-01T12:01:00Z",
    lifecycle_state: lifecycle,
    labels: { env: "lab" },
    metadata: { synthetic: true },
  };
}

const FIXTURES: Record<string, Record<string, unknown>> = {
  artifact: {
    ...base("artifact", "imported"),
    artifact_type: "event_log",
    media_type: "application/json",
    filename: "sample-events.json",
    size_bytes: 3,
    sha256: SHA,
    source_type: "test_fixture",
    source_reference: "fixtures/sample-events.json",
    acquired_at: "2024-06-01T12:00:00Z",
    storage_reference: "store://artifacts/018f1a2b-3c4d-7000-8000-000000000001",
    provenance: {
      source: "synthetic-lab",
      method: "fixture-load",
      recorded_at: "2024-06-01T12:00:00Z",
      actor_id: "tester-1",
    },
  },
  evidence: {
    ...base("evidence", "observed"),
    artifact_id: ID2,
    evidence_type: "event",
    location: { kind: "event_id", value: "EVT-42" },
    observed_at: "2024-06-01T12:00:00Z",
    observation: {
      summary: "Synthetic process start observed in lab fixture",
      derived: false,
      details: { process: "demo.exe" },
    },
    provenance: {
      source: `artifact:${ID2}`,
      method: "parser-v1",
      recorded_at: "2024-06-01T12:00:00Z",
      actor_id: "job-parser",
    },
    confidence: 0.9,
  },
  detection: {
    ...base("detection", "new"),
    rule_id: "rule.lab.demo",
    rule_version: "1.0.0",
    source_artifact_ids: [ID2],
    evidence_ids: [ID],
    detection_type: "rule_match",
    severity: "medium",
    confidence: 0.8,
    title: "Synthetic detection",
    explanation: "Matched synthetic lab indicator against fixture evidence.",
  },
  timeline_event: {
    ...base("timeline_event", "recorded"),
    event_type: "process_start",
    observed_at: "2024-06-01T12:00:00Z",
    timestamp_quality: "exact",
    source_reference: `evidence:${ID}`,
    description: "Synthetic process start timeline event",
    related_entity_ids: [ID, ID2],
    confidence: 1.0,
  },
  case: {
    ...base("case", "draft"),
    title: "Synthetic lab case",
    description: "Authorized synthetic investigation container",
    case_type: "security_validation",
    priority: "medium",
    scope: {
      authorization_reference: "AUTH-LAB-001",
      systems: ["hes-devkit-virtual"],
      environments: ["lab"],
    },
    owner_reference: "analyst-1",
    artifact_ids: [ID2],
    evidence_ids: [ID],
    detection_ids: [],
    timeline_event_ids: [],
  },
  device: {
    ...base("device", "unknown"),
    device_identifier: "hes-devkit-001",
    device_type: "virtual",
    hardware_family: "hes-devkit",
    hardware_revision: "rev-a",
    architecture: "aarch64",
    firmware_version: "0.1.0",
    operating_system_version: "linux-6.6",
    capabilities: ["boot", "update", "rollback"],
    trust_state: "unknown",
  },
  update: {
    ...base("update", "draft"),
    package_version: "0.1.0",
    package_type: "firmware",
    target_device_family: "hes-devkit",
    compatible_hardware_revisions: ["rev-a", "rev-b"],
    artifact_ids: [ID2],
    package_sha256: SHA,
    signature_metadata: {
      algorithm: "ed25519",
      public_key_id: "lab-signing-key-1",
      signature_present: true,
      signature_valid: false,
    },
    release_notes: "Synthetic draft update for schema validation.",
    rollback_policy: {
      strategy: "previous_known_good",
      automatic: true,
      max_attempts: 2,
    },
  },
  job: {
    ...base("job", "queued"),
    job_type: "validate",
    input_entity_ids: [ID2],
    output_entity_ids: [],
    requested_by: "analyst-1",
    priority: "medium",
    attempt_count: 0,
    resource_limits: {
      timeout_seconds: 300,
      max_memory_mb: 512,
      max_cpu_percent: 50,
    },
  },
  policy: {
    ...base("policy", "draft"),
    policy_type: "evidence",
    subject: "role:analyst",
    action: "evidence.seal",
    resource: "evidence:*",
    effect: "require_approval",
    conditions: { environment: "lab" },
    priority: 100,
    version: "1.0.0",
    created_by: "security-admin",
  },
};

describe("HideEyeSaw Prompt 03 domain validators", () => {
  it("accepts valid fixtures for all nine entities", () => {
    const types = Object.keys(FIXTURES) as Array<Parameters<typeof validateEntity>[0]>;
    for (const entityType of types) {
      expect(() => validateEntity(entityType, FIXTURES[entityType])).not.toThrow();
    }
  });

  it("rejects unknown fields, bad sha256, bad confidence, and malformed JSON", () => {
    expect(() =>
      validateArtifact({ ...FIXTURES["artifact"], extra_field: true }),
    ).toThrow(DomainValidationError);
    expect(() =>
      validateArtifact({ ...FIXTURES["artifact"], sha256: "not-a-hash" }),
    ).toThrow(DomainValidationError);
    expect(() => validateEvidence({ ...FIXTURES["evidence"], confidence: 1.5 })).toThrow(
      DomainValidationError,
    );
    expect(() => parseJsonStrict("{")).toThrow(DomainValidationError);
  });

  it("rejects unsupported schema versions and empty detection refs", () => {
    expect(() =>
      validateArtifact({ ...FIXTURES["artifact"], schema_version: "9.9.9" }),
    ).toThrow(/unsupported schema version/);
    expect(() =>
      validateDetection({
        ...FIXTURES["detection"],
        source_artifact_ids: [],
        evidence_ids: [],
      }),
    ).toThrow(/at least one/);
  });
});

describe("lifecycle transitions", () => {
  it("allows documented transitions and rejects illegal ones", () => {
    expect(() => {
      assertArtifactTransition("imported", "validated");
    }).not.toThrow();
    expect(() => {
      assertEvidenceTransition("observed", "reviewed");
    }).not.toThrow();
    expect(() => {
      assertDetectionTransition("new", "triaged");
    }).not.toThrow();
    expect(() => {
      assertCaseTransition("draft", "open");
    }).not.toThrow();
    expect(() => {
      assertJobTransition("queued", "running");
    }).not.toThrow();
    expect(() => {
      assertPolicyTransition("draft", "active");
    }).not.toThrow();
    expect(() => {
      assertArtifactTransition("imported", "sealed");
    }).toThrow(LifecycleTransitionError);
    expect(() => {
      assertEvidenceTransition("sealed", "observed");
    }).toThrow(LifecycleTransitionError);
  });
});

describe("canonical hashing and timeline ordering", () => {
  it("produces stable canonical JSON and SHA-256", async () => {
    const a = canonicalize({ b: 1, a: { d: 2, c: 3 } });
    const b = canonicalize({ a: { c: 3, d: 2 }, b: 1 });
    expect(a).toBe(b);
    const hash = await sha256Canonical({ a: 1, b: 2 });
    expect(hash).toMatch(/^[a-f0-9]{64}$/);
    expect(await sha256Canonical({ b: 2, a: 1 })).toBe(hash);
  });

  it("orders equal timestamps by stable id", () => {
    const events = [
      { observed_at: "2024-01-01T00:00:00Z", id: "018f1a2b-3c4d-7000-8000-000000000002" },
      { observed_at: "2024-01-01T00:00:00Z", id: "018f1a2b-3c4d-7000-8000-000000000001" },
    ];
    events.sort(compareTimelineOrder);
    expect(events[0]?.id.endsWith("0001")).toBe(true);
  });
});

describe("evidence sealing fortress", () => {
  it("seals evidence, rejects mutation/deletion, and supports superseding corrections", async () => {
    const audit = createMemoryAuditLog();
    const baseEvidence = validateEvidence(FIXTURES["evidence"]);
    const reviewed = { ...baseEvidence, lifecycle_state: "reviewed" as const };
    const sealed = await sealEvidence(
      reviewed,
      "analyst-1",
      audit,
      "2024-06-01T12:05:00Z",
    );
    expect(sealed.lifecycle_state).toBe("sealed");
    expect(sealed.sealed_record_hash).toMatch(/^[a-f0-9]{64}$/);

    expect(() => {
      assertSealedImmutable(sealed, "mutate", "analyst-1", audit);
    }).toThrow(SealedEvidenceError);
    expect(() => {
      assertSealedImmutable(sealed, "delete", "analyst-1", audit);
    }).toThrow(SealedEvidenceError);

    const correction = buildCorrectionRecord(
      sealed,
      "018f1a2b-3c4d-7000-8000-000000000099",
      "Clarify observation wording",
      { summary: "Corrected synthetic observation", derived: false },
      "analyst-1",
      audit,
    );
    expect(correction.supersedes_id).toBe(sealed.id);
    expect(sealed.observation.summary).toBe(baseEvidence.observation.summary);
    expect(
      audit.events.some((e) => e.action === "evidence.mutate" && e.outcome === "denied"),
    ).toBe(true);
    expect(
      audit.events.some((e) => e.action === "evidence.delete" && e.outcome === "denied"),
    ).toBe(true);
    expect(
      audit.events.some(
        (e) => e.action === "evidence.correct" && e.outcome === "allowed",
      ),
    ).toBe(true);

    const sealedAgain: Evidence = sealed;
    expect(sealedAgain.sealed_at).toBe("2024-06-01T12:05:00Z");
  });
});
