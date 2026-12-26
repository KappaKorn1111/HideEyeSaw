#!/usr/bin/env python3
"""Generate HideEyeSaw Prompt 03 v1 domain schemas and synthetic fixtures.

This is a one-shot authoring helper. Generated files are committed as source of truth.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
COMPAT = ROOT / "tests" / "fixtures" / "compatibility"

UUID = "018f1a2b-3c4d-7000-8000-000000000001"
UUID2 = "018f1a2b-3c4d-7000-8000-000000000002"
UUID3 = "018f1a2b-3c4d-7000-8000-000000000003"
UUID4 = "018f1a2b-3c4d-7000-8000-000000000004"
SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
TS = "2024-06-01T12:00:00Z"
TS2 = "2024-06-01T12:01:00Z"


def dump(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def common_defs() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:hideeyesaw:schema:common:v1",
        "title": "HideEyeSaw Shared Schema Definitions",
        "description": "Reusable Draft 2020-12 definitions for HideEyeSaw domain entities.",
        "type": "object",
        "additionalProperties": False,
        # Marker so schemas-check accepts this document as a versioned contract.
        "required": ["schema_version"],
        "properties": {
            "schema_version": {"type": "string", "const": "1.0.0"},
        },
        "$defs": {
            "schemaVersion": {
                "type": "string",
                "const": "1.0.0",
                "description": "Major.minor.patch schema contract version.",
            },
            "entityId": {
                "type": "string",
                "format": "uuid",
                "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                "description": "RFC 9562 UUID. Newly created entities use UUIDv7.",
            },
            "timestamp": {
                "type": "string",
                "format": "date-time",
                "description": "RFC 3339 timestamp normalized to UTC (Z or offset).",
            },
            "sha256": {
                "type": "string",
                "pattern": "^[a-f0-9]{64}$",
                "description": "Lowercase hex SHA-256 digest.",
            },
            "confidence": {
                "type": "number",
                "minimum": 0.0,
                "maximum": 1.0,
            },
            "severity": {
                "type": "string",
                "enum": ["informational", "low", "medium", "high", "critical"],
            },
            "priority": {
                "type": "string",
                "enum": ["low", "medium", "high", "critical"],
            },
            "labels": {
                "type": "object",
                "description": "Deterministic key-value labels. Keys and values are non-empty strings.",
                "additionalProperties": {"type": "string", "minLength": 1, "maxLength": 256},
                "propertyNames": {"type": "string", "minLength": 1, "maxLength": 128},
                "maxProperties": 64,
            },
            "metadata": {
                "type": "object",
                "description": "Non-secret structured metadata. Must not contain credentials or private keys.",
                "additionalProperties": True,
                "maxProperties": 128,
            },
            "provenance": {
                "type": "object",
                "additionalProperties": False,
                "required": ["source", "method", "recorded_at"],
                "properties": {
                    "source": {"type": "string", "minLength": 1, "maxLength": 512},
                    "method": {"type": "string", "minLength": 1, "maxLength": 256},
                    "recorded_at": {"$ref": "#/$defs/timestamp"},
                    "actor_id": {"type": "string", "minLength": 1, "maxLength": 256},
                    "notes": {"type": "string", "maxLength": 4096},
                },
            },
            "resourceLimits": {
                "type": "object",
                "additionalProperties": False,
                "required": ["timeout_seconds", "max_memory_mb"],
                "properties": {
                    "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400},
                    "max_memory_mb": {"type": "integer", "minimum": 1, "maximum": 1048576},
                    "max_cpu_percent": {"type": "integer", "minimum": 1, "maximum": 100},
                    "max_disk_mb": {"type": "integer", "minimum": 1, "maximum": 1048576},
                },
            },
            "errorObject": {
                "type": "object",
                "additionalProperties": False,
                "required": ["code", "message"],
                "properties": {
                    "code": {"type": "string", "minLength": 1, "maxLength": 128},
                    "message": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "details": {"type": "object", "additionalProperties": True},
                    "retryable": {"type": "boolean"},
                },
            },
            "paginationMetadata": {
                "type": "object",
                "additionalProperties": False,
                "required": ["limit", "offset", "total"],
                "properties": {
                    "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
                    "offset": {"type": "integer", "minimum": 0},
                    "total": {"type": "integer", "minimum": 0},
                    "next_cursor": {"type": ["string", "null"], "maxLength": 512},
                },
            },
            "auditMetadata": {
                "type": "object",
                "additionalProperties": False,
                "required": ["actor_id", "action", "occurred_at", "outcome"],
                "properties": {
                    "actor_id": {"type": "string", "minLength": 1, "maxLength": 256},
                    "action": {"type": "string", "minLength": 1, "maxLength": 128},
                    "occurred_at": {"$ref": "#/$defs/timestamp"},
                    "outcome": {"type": "string", "enum": ["allowed", "denied", "error"]},
                    "reason": {"type": "string", "maxLength": 2048},
                    "job_id": {"$ref": "#/$defs/entityId"},
                    "correlation_id": {"type": "string", "maxLength": 256},
                },
            },
            "nonEmptyString": {"type": "string", "minLength": 1, "maxLength": 4096},
            "entityIdList": {
                "type": "array",
                "items": {"$ref": "#/$defs/entityId"},
                "uniqueItems": True,
                "maxItems": 10000,
            },
        },
    }


COMMON_REF = "urn:hideeyesaw:schema:common:v1#/$defs"


def base_props(entity_type: str, lifecycle_enum: list[str]) -> dict:
    return {
        "id": {"$ref": f"{COMMON_REF}/entityId"},
        "entity_type": {"type": "string", "const": entity_type},
        "schema_version": {"$ref": f"{COMMON_REF}/schemaVersion"},
        "created_at": {"$ref": f"{COMMON_REF}/timestamp"},
        "updated_at": {"$ref": f"{COMMON_REF}/timestamp"},
        "lifecycle_state": {"type": "string", "enum": lifecycle_enum},
        "labels": {"$ref": f"{COMMON_REF}/labels"},
        "metadata": {"$ref": f"{COMMON_REF}/metadata"},
    }


def entity_schema(
    entity: str,
    title: str,
    description: str,
    entity_type: str,
    lifecycle_enum: list[str],
    required_extra: list[str],
    props_extra: dict,
    examples: list[dict],
) -> dict:
    props = base_props(entity_type, lifecycle_enum)
    props.update(props_extra)
    required = [
        "id",
        "entity_type",
        "schema_version",
        "created_at",
        "updated_at",
        "lifecycle_state",
        "labels",
        "metadata",
        *required_extra,
    ]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"urn:hideeyesaw:schema:{entity}:v1",
        "title": title,
        "description": description,
        "type": "object",
        "additionalProperties": False,
        "required": required,
        "properties": props,
        "examples": examples,
    }


def base_entity(
    entity_type: str,
    lifecycle: str,
    entity_id: str = UUID,
    created: str = TS,
    updated: str = TS2,
) -> dict:
    return {
        "id": entity_id,
        "entity_type": entity_type,
        "schema_version": "1.0.0",
        "created_at": created,
        "updated_at": updated,
        "lifecycle_state": lifecycle,
        "labels": {"env": "lab"},
        "metadata": {"synthetic": True},
    }


def build_artifacts() -> None:
    artifact_types = [
        "event_log",
        "filesystem_record",
        "registry_record",
        "telemetry",
        "firmware",
        "update_package",
        "report",
        "archive",
        "configuration",
        "research_metadata",
        "unknown",
    ]
    source_types = [
        "local_import",
        "authorized_collection",
        "generated",
        "virtual_device",
        "physical_device",
        "test_fixture",
    ]
    lifecycle = ["imported", "validated", "quarantined", "sealed", "rejected", "archived"]
    example = {
        **base_entity("artifact", "imported"),
        "artifact_type": "event_log",
        "media_type": "application/json",
        "filename": "sample-events.json",
        "size_bytes": 3,
        "sha256": SHA,
        "source_type": "test_fixture",
        "source_reference": "fixtures/sample-events.json",
        "acquired_at": TS,
        "storage_reference": "store://artifacts/018f1a2b-3c4d-7000-8000-000000000001",
        "provenance": {
            "source": "synthetic-lab",
            "method": "fixture-load",
            "recorded_at": TS,
            "actor_id": "tester-1",
        },
    }
    schema = entity_schema(
        "artifact",
        "HideEyeSaw Artifact",
        "Imported, generated, collected, or packaged digital object.",
        "artifact",
        lifecycle,
        [
            "artifact_type",
            "media_type",
            "filename",
            "size_bytes",
            "sha256",
            "source_type",
            "source_reference",
            "acquired_at",
            "storage_reference",
            "provenance",
        ],
        {
            "artifact_type": {"type": "string", "enum": artifact_types},
            "media_type": {"type": "string", "minLength": 1, "maxLength": 256},
            "filename": {"type": "string", "minLength": 1, "maxLength": 1024},
            "size_bytes": {"type": "integer", "minimum": 0},
            "sha256": {"$ref": f"{COMMON_REF}/sha256"},
            "source_type": {"type": "string", "enum": source_types},
            "source_reference": {"type": "string", "minLength": 1, "maxLength": 2048},
            "acquired_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "storage_reference": {"type": "string", "minLength": 1, "maxLength": 2048},
            "provenance": {"$ref": f"{COMMON_REF}/provenance"},
        },
        [example],
    )
    dump(SCHEMAS / "artifact/v1/artifact.schema.json", schema)
    dump(SCHEMAS / "artifact/v1/fixtures/valid-minimum.json", example)
    complete = dict(example)
    complete["labels"] = {"env": "lab", "case": "demo"}
    complete["metadata"] = {"synthetic": True, "note": "complete"}
    dump(SCHEMAS / "artifact/v1/fixtures/valid-complete.json", complete)
    dump(
        SCHEMAS / "artifact/v1/fixtures/invalid-unknown-field.json",
        {**example, "extra_field": True},
    )
    dump(
        SCHEMAS / "artifact/v1/fixtures/invalid-sha256.json",
        {**example, "sha256": "not-a-hash"},
    )
    dump(
        SCHEMAS / "artifact/v1/fixtures/invalid-lifecycle.json",
        {**example, "lifecycle_state": "weaponized"},
    )
    write_compat("artifact", example, "sealed" if False else "imported")


def write_compat(entity: str, payload: dict, lifecycle: str) -> None:
    fixture = {
        "fixture_id": f"compat-{entity}-v1-001",
        "description": f"Historical valid v1 {entity} payload must remain readable.",
        "schema_id": f"urn:hideeyesaw:schema:{entity}:v1",
        "expected_validation": "valid",
        "expected_lifecycle_state": lifecycle,
        "expected_migration_result": {
            "migrated": False,
            "from_version": "1.0.0",
            "to_version": "1.0.0",
            "preserved_id": payload["id"],
        },
        "expected_normalized_output": payload,
        "payload": payload,
    }
    dump(COMPAT / entity / "v1" / "valid-historical.json", fixture)


def build_evidence() -> None:
    lifecycle = ["observed", "reviewed", "sealed", "rejected", "archived"]
    evidence_types = [
        "event",
        "file_observation",
        "process_observation",
        "account_observation",
        "registry_observation",
        "network_observation",
        "configuration_observation",
        "firmware_observation",
        "update_observation",
        "analyst_note",
        "derived_observation",
    ]
    example = {
        **base_entity("evidence", "observed"),
        "artifact_id": UUID2,
        "evidence_type": "event",
        "location": {"kind": "event_id", "value": "EVT-42"},
        "observed_at": TS,
        "observation": {
            "summary": "Synthetic process start observed in lab fixture",
            "derived": False,
            "details": {"process": "demo.exe"},
        },
        "provenance": {
            "source": f"artifact:{UUID2}",
            "method": "parser-v1",
            "recorded_at": TS,
            "actor_id": "job-parser",
        },
        "confidence": 0.9,
    }
    schema = entity_schema(
        "evidence",
        "HideEyeSaw Evidence",
        "Authoritative observation extracted from an Artifact.",
        "evidence",
        lifecycle,
        [
            "artifact_id",
            "evidence_type",
            "location",
            "observed_at",
            "observation",
            "provenance",
            "confidence",
        ],
        {
            "artifact_id": {"$ref": f"{COMMON_REF}/entityId"},
            "evidence_type": {"type": "string", "enum": evidence_types},
            "location": {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind", "value"],
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": [
                            "event_id",
                            "record_number",
                            "byte_offset",
                            "path",
                            "structured_field",
                        ],
                    },
                    "value": {"type": "string", "minLength": 1, "maxLength": 4096},
                },
            },
            "observed_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "observation": {
                "type": "object",
                "additionalProperties": False,
                "required": ["summary", "derived"],
                "properties": {
                    "summary": {"type": "string", "minLength": 1, "maxLength": 4096},
                    "derived": {"type": "boolean"},
                    "details": {"type": "object", "additionalProperties": True},
                },
            },
            "provenance": {"$ref": f"{COMMON_REF}/provenance"},
            "confidence": {"$ref": f"{COMMON_REF}/confidence"},
            "case_id": {"$ref": f"{COMMON_REF}/entityId"},
            "related_entity_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "source_record_id": {"type": "string", "minLength": 1, "maxLength": 512},
            "content_digest": {"$ref": f"{COMMON_REF}/sha256"},
            "redaction_status": {
                "type": "string",
                "enum": ["none", "partial", "full"],
            },
            "supersedes_id": {"$ref": f"{COMMON_REF}/entityId"},
            "correction_reason": {"type": "string", "minLength": 1, "maxLength": 2048},
            "sealed_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "sealed_record_hash": {"$ref": f"{COMMON_REF}/sha256"},
            "previous_seal_hash": {"$ref": f"{COMMON_REF}/sha256"},
        },
        [example],
    )
    dump(SCHEMAS / "evidence/v1/evidence.schema.json", schema)
    dump(SCHEMAS / "evidence/v1/fixtures/valid-minimum.json", example)
    sealed = {
        **example,
        "id": UUID3,
        "lifecycle_state": "sealed",
        "sealed_at": TS2,
        "sealed_record_hash": SHA,
        "previous_seal_hash": None,
        "updated_at": TS2,
    }
    # previous_seal_hash null not allowed by schema type; omit instead
    sealed.pop("previous_seal_hash")
    dump(SCHEMAS / "evidence/v1/fixtures/valid-sealed.json", sealed)
    dump(
        SCHEMAS / "evidence/v1/fixtures/invalid-confidence.json",
        {**example, "confidence": 1.5},
    )
    dump(
        SCHEMAS / "evidence/v1/fixtures/invalid-unknown-field.json",
        {**example, "hack": True},
    )
    write_compat("evidence", example, "observed")


def build_detection() -> None:
    lifecycle = ["new", "triaged", "confirmed", "false_positive", "dismissed", "archived"]
    detection_types = [
        "rule_match",
        "correlation",
        "anomaly",
        "integrity_failure",
        "update_failure",
        "policy_violation",
        "analyst_finding",
    ]
    example = {
        **base_entity("detection", "new"),
        "rule_id": "rule.lab.demo",
        "rule_version": "1.0.0",
        "source_artifact_ids": [UUID2],
        "evidence_ids": [UUID],
        "detection_type": "rule_match",
        "severity": "medium",
        "confidence": 0.8,
        "title": "Synthetic detection",
        "explanation": "Matched synthetic lab indicator against fixture evidence.",
    }
    schema = entity_schema(
        "detection",
        "HideEyeSaw Detection",
        "Rule-based or analyst-reviewed identification of an observable condition.",
        "detection",
        lifecycle,
        [
            "rule_id",
            "rule_version",
            "source_artifact_ids",
            "evidence_ids",
            "detection_type",
            "severity",
            "confidence",
            "title",
            "explanation",
        ],
        {
            "rule_id": {"type": "string", "minLength": 1, "maxLength": 256},
            "rule_version": {"type": "string", "minLength": 1, "maxLength": 64},
            "source_artifact_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "evidence_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "detection_type": {"type": "string", "enum": detection_types},
            "severity": {"$ref": f"{COMMON_REF}/severity"},
            "confidence": {"$ref": f"{COMMON_REF}/confidence"},
            "title": {"type": "string", "minLength": 1, "maxLength": 512},
            "explanation": {"type": "string", "minLength": 1, "maxLength": 8192},
            "analyst_decision": {
                "type": "string",
                "enum": ["pending", "confirmed", "false_positive", "dismissed"],
            },
        },
        [example],
    )
    # Require at least one of source_artifact_ids or evidence_ids via anyOf at root
    schema["anyOf"] = [
        {"properties": {"source_artifact_ids": {"minItems": 1}}, "required": ["source_artifact_ids"]},
        {"properties": {"evidence_ids": {"minItems": 1}}, "required": ["evidence_ids"]},
    ]
    dump(SCHEMAS / "detection/v1/detection.schema.json", schema)
    dump(SCHEMAS / "detection/v1/fixtures/valid-minimum.json", example)
    dump(
        SCHEMAS / "detection/v1/fixtures/invalid-severity.json",
        {**example, "severity": "nuclear"},
    )
    dump(
        SCHEMAS / "detection/v1/fixtures/invalid-empty-refs.json",
        {**example, "source_artifact_ids": [], "evidence_ids": []},
    )
    write_compat("detection", example, "new")


def build_timeline() -> None:
    lifecycle = ["recorded", "reviewed", "published", "archived"]
    example = {
        **base_entity("timeline_event", "recorded"),
        "event_type": "process_start",
        "observed_at": TS,
        "timestamp_quality": "exact",
        "source_reference": f"evidence:{UUID}",
        "description": "Synthetic process start timeline event",
        "related_entity_ids": [UUID, UUID2],
        "confidence": 1.0,
        "source_timestamp_raw": "2024-06-01T12:00:00+00:00",
    }
    schema = entity_schema(
        "timeline-event",
        "HideEyeSaw Timeline Event",
        "Chronological event associated with a Case, Artifact, Device, or Evidence record.",
        "timeline_event",
        lifecycle,
        [
            "event_type",
            "observed_at",
            "timestamp_quality",
            "source_reference",
            "description",
            "related_entity_ids",
            "confidence",
        ],
        {
            "event_type": {"type": "string", "minLength": 1, "maxLength": 128},
            "observed_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "timestamp_quality": {
                "type": "string",
                "enum": ["exact", "approximate", "inferred", "range", "unknown"],
            },
            "source_reference": {"type": "string", "minLength": 1, "maxLength": 2048},
            "description": {"type": "string", "minLength": 1, "maxLength": 8192},
            "related_entity_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "confidence": {"$ref": f"{COMMON_REF}/confidence"},
            "source_timestamp_raw": {"type": "string", "minLength": 1, "maxLength": 128},
            "case_id": {"$ref": f"{COMMON_REF}/entityId"},
        },
        [example],
    )
    dump(SCHEMAS / "timeline-event/v1/timeline-event.schema.json", schema)
    dump(SCHEMAS / "timeline-event/v1/fixtures/valid-minimum.json", example)
    dump(
        SCHEMAS / "timeline-event/v1/fixtures/invalid-timestamp-quality.json",
        {**example, "timestamp_quality": "guess"},
    )
    write_compat("timeline-event", example, "recorded")


def build_case() -> None:
    lifecycle = ["draft", "open", "triage", "investigating", "review", "closed", "archived"]
    case_types = [
        "forensic_review",
        "malware_research",
        "firmware_review",
        "update_review",
        "security_validation",
        "incident_analysis",
        "engineering_investigation",
    ]
    example = {
        **base_entity("case", "draft"),
        "title": "Synthetic lab case",
        "description": "Authorized synthetic investigation container",
        "case_type": "security_validation",
        "priority": "medium",
        "scope": {
            "authorization_reference": "AUTH-LAB-001",
            "systems": ["hes-devkit-virtual"],
            "environments": ["lab"],
        },
        "owner_reference": "analyst-1",
        "artifact_ids": [UUID2],
        "evidence_ids": [UUID],
        "detection_ids": [],
        "timeline_event_ids": [],
    }
    schema = entity_schema(
        "case",
        "HideEyeSaw Case",
        "Authorized investigation or engineering review container.",
        "case",
        lifecycle,
        [
            "title",
            "description",
            "case_type",
            "priority",
            "scope",
            "owner_reference",
            "artifact_ids",
            "evidence_ids",
            "detection_ids",
            "timeline_event_ids",
        ],
        {
            "title": {"type": "string", "minLength": 1, "maxLength": 512},
            "description": {"type": "string", "minLength": 1, "maxLength": 16384},
            "case_type": {"type": "string", "enum": case_types},
            "priority": {"$ref": f"{COMMON_REF}/priority"},
            "scope": {
                "type": "object",
                "additionalProperties": False,
                "required": ["authorization_reference", "systems", "environments"],
                "properties": {
                    "authorization_reference": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 512,
                    },
                    "systems": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "minItems": 1,
                    },
                    "environments": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                        "minItems": 1,
                    },
                },
            },
            "owner_reference": {"type": "string", "minLength": 1, "maxLength": 256},
            "artifact_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "evidence_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "detection_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "timeline_event_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "closure_reason": {"type": "string", "minLength": 1, "maxLength": 4096},
            "notes": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["id", "body", "created_at", "author_id"],
                    "properties": {
                        "id": {"$ref": f"{COMMON_REF}/entityId"},
                        "body": {"type": "string", "minLength": 1, "maxLength": 16384},
                        "created_at": {"$ref": f"{COMMON_REF}/timestamp"},
                        "author_id": {"type": "string", "minLength": 1},
                    },
                },
            },
        },
        [example],
    )
    dump(SCHEMAS / "case/v1/case.schema.json", schema)
    dump(SCHEMAS / "case/v1/fixtures/valid-minimum.json", example)
    dump(
        SCHEMAS / "case/v1/fixtures/invalid-lifecycle.json",
        {**example, "lifecycle_state": "weaponize"},
    )
    write_compat("case", example, "draft")


def build_device() -> None:
    lifecycle = ["unknown", "unverified", "verified", "quarantined", "revoked", "retired"]
    example = {
        **base_entity("device", "unknown"),
        "device_identifier": "hes-devkit-001",
        "device_type": "virtual",
        "hardware_family": "hes-devkit",
        "hardware_revision": "rev-a",
        "architecture": "aarch64",
        "firmware_version": "0.1.0",
        "operating_system_version": "linux-6.6",
        "capabilities": ["boot", "update", "rollback"],
        "trust_state": "unknown",
    }
    schema = entity_schema(
        "device",
        "HideEyeSaw Device",
        "Physical or virtual device participating in HideEyeSaw workflows.",
        "device",
        lifecycle,
        [
            "device_identifier",
            "device_type",
            "hardware_family",
            "hardware_revision",
            "architecture",
            "firmware_version",
            "operating_system_version",
            "capabilities",
            "trust_state",
        ],
        {
            "device_identifier": {"type": "string", "minLength": 1, "maxLength": 256},
            "device_type": {
                "type": "string",
                "enum": ["virtual", "development", "test", "production", "recovery"],
            },
            "hardware_family": {"type": "string", "minLength": 1, "maxLength": 128},
            "hardware_revision": {"type": "string", "minLength": 1, "maxLength": 128},
            "architecture": {
                "type": "string",
                "enum": ["armv7", "armv7em", "aarch64", "x86_64", "riscv64"],
            },
            "firmware_version": {"type": "string", "minLength": 1, "maxLength": 128},
            "operating_system_version": {"type": "string", "minLength": 1, "maxLength": 128},
            "capabilities": {
                "type": "array",
                "items": {"type": "string", "minLength": 1, "maxLength": 64},
                "uniqueItems": True,
            },
            "trust_state": {
                "type": "string",
                "enum": ["unknown", "unverified", "verified", "quarantined", "revoked"],
            },
            "firmware_artifact_id": {"$ref": f"{COMMON_REF}/entityId"},
        },
        [example],
    )
    dump(SCHEMAS / "device/v1/device.schema.json", schema)
    dump(SCHEMAS / "device/v1/fixtures/valid-minimum.json", example)
    dump(
        SCHEMAS / "device/v1/fixtures/invalid-device-type.json",
        {**example, "device_type": "attacker"},
    )
    write_compat("device", example, "unknown")


def build_update() -> None:
    lifecycle = [
        "draft",
        "built",
        "signed",
        "verified",
        "staged",
        "installing",
        "healthy",
        "failed",
        "rolled_back",
        "rejected",
        "revoked",
    ]
    package_types = [
        "firmware",
        "bootloader",
        "kernel",
        "root_filesystem",
        "application",
        "configuration",
        "recovery",
        "combined",
    ]
    example = {
        **base_entity("update", "draft"),
        "package_version": "0.1.0",
        "package_type": "firmware",
        "target_device_family": "hes-devkit",
        "compatible_hardware_revisions": ["rev-a", "rev-b"],
        "artifact_ids": [UUID2],
        "package_sha256": SHA,
        "signature_metadata": {
            "algorithm": "ed25519",
            "public_key_id": "lab-signing-key-1",
            "signature_present": True,
            "signature_valid": False,
        },
        "release_notes": "Synthetic draft update for schema validation.",
        "rollback_policy": {
            "strategy": "previous_known_good",
            "automatic": True,
            "max_attempts": 2,
        },
    }
    schema = entity_schema(
        "update",
        "HideEyeSaw Update",
        "Software, firmware, configuration, or recovery package.",
        "update",
        lifecycle,
        [
            "package_version",
            "package_type",
            "target_device_family",
            "compatible_hardware_revisions",
            "artifact_ids",
            "package_sha256",
            "signature_metadata",
            "release_notes",
            "rollback_policy",
        ],
        {
            "package_version": {"type": "string", "minLength": 1, "maxLength": 128},
            "package_type": {"type": "string", "enum": package_types},
            "target_device_family": {"type": "string", "minLength": 1, "maxLength": 128},
            "compatible_hardware_revisions": {
                "type": "array",
                "items": {"type": "string", "minLength": 1},
                "minItems": 1,
            },
            "artifact_ids": {"$ref": f"{COMMON_REF}/entityIdList", "minItems": 1},
            "package_sha256": {"$ref": f"{COMMON_REF}/sha256"},
            "signature_metadata": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "algorithm",
                    "public_key_id",
                    "signature_present",
                    "signature_valid",
                ],
                "properties": {
                    "algorithm": {"type": "string", "minLength": 1, "maxLength": 64},
                    "public_key_id": {"type": "string", "minLength": 1, "maxLength": 256},
                    "signature_present": {"type": "boolean"},
                    "signature_valid": {"type": "boolean"},
                },
            },
            "release_notes": {"type": "string", "minLength": 1, "maxLength": 16384},
            "rollback_policy": {
                "type": "object",
                "additionalProperties": False,
                "required": ["strategy", "automatic", "max_attempts"],
                "properties": {
                    "strategy": {
                        "type": "string",
                        "enum": [
                            "previous_known_good",
                            "factory_image",
                            "manual",
                            "none_explicit",
                        ],
                    },
                    "automatic": {"type": "boolean"},
                    "max_attempts": {"type": "integer", "minimum": 0, "maximum": 100},
                },
            },
            "failure": {"$ref": f"{COMMON_REF}/errorObject"},
            "downgrade_permitted": {"type": "boolean"},
        },
        [example],
    )
    dump(SCHEMAS / "update/v1/update.schema.json", schema)
    dump(SCHEMAS / "update/v1/fixtures/valid-minimum.json", example)
    dump(
        SCHEMAS / "update/v1/fixtures/invalid-unsigned-hash.json",
        {**example, "package_sha256": "zz"},
    )
    write_compat("update", example, "draft")


def build_job() -> None:
    lifecycle = [
        "queued",
        "running",
        "succeeded",
        "failed",
        "cancelled",
        "timed_out",
        "blocked",
    ]
    job_types = [
        "ingest",
        "parse",
        "validate",
        "detect",
        "correlate",
        "build_report",
        "build_firmware",
        "validate_update",
        "simulate_boot",
        "simulate_update",
        "simulate_rollback",
        "schema_migration",
    ]
    example = {
        **base_entity("job", "queued"),
        "job_type": "validate",
        "input_entity_ids": [UUID2],
        "output_entity_ids": [],
        "requested_by": "analyst-1",
        "priority": "medium",
        "attempt_count": 0,
        "resource_limits": {
            "timeout_seconds": 300,
            "max_memory_mb": 512,
            "max_cpu_percent": 50,
        },
        "started_at": None,
        "completed_at": None,
        "failure": None,
    }
    # nullables: use omit for null optional in valid fixture to keep strictness
    clean = {k: v for k, v in example.items() if v is not None}
    schema = entity_schema(
        "job",
        "HideEyeSaw Job",
        "Controlled asynchronous operation.",
        "job",
        lifecycle,
        [
            "job_type",
            "input_entity_ids",
            "output_entity_ids",
            "requested_by",
            "priority",
            "attempt_count",
            "resource_limits",
        ],
        {
            "job_type": {"type": "string", "enum": job_types},
            "input_entity_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "output_entity_ids": {"$ref": f"{COMMON_REF}/entityIdList"},
            "requested_by": {"type": "string", "minLength": 1, "maxLength": 256},
            "priority": {"$ref": f"{COMMON_REF}/priority"},
            "attempt_count": {"type": "integer", "minimum": 0, "maximum": 10000},
            "resource_limits": {"$ref": f"{COMMON_REF}/resourceLimits"},
            "started_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "completed_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "failure": {"$ref": f"{COMMON_REF}/errorObject"},
            "cancellation_reason": {"type": "string", "minLength": 1, "maxLength": 2048},
        },
        [clean],
    )
    dump(SCHEMAS / "job/v1/job.schema.json", schema)
    dump(SCHEMAS / "job/v1/fixtures/valid-minimum.json", clean)
    dump(
        SCHEMAS / "job/v1/fixtures/invalid-negative-attempts.json",
        {**clean, "attempt_count": -1},
    )
    write_compat("job", clean, "queued")


def build_policy() -> None:
    # Additive Prompt 07 extensions keep Prompt 03 values and remaining types.
    lifecycle = ["draft", "active", "suspended", "expired", "revoked", "archived"]
    policy_types = [
        "access",
        "evidence",
        "case",
        "job",
        "device",
        "sandbox",
        "update",
        "build",
        "export",
        "retention",
        "approval",
        "ai_permission",
        "administrative",
    ]
    example = {
        **base_entity("policy", "draft"),
        "policy_type": "evidence",
        "subject": "role:analyst",
        "action": "evidence.seal",
        "resource": "evidence:*",
        "effect": "require_approval",
        "conditions": {"environment": "lab"},
        "priority": 100,
        "version": "1.0.0",
        "created_by": "security-admin",
    }
    schema = entity_schema(
        "policy",
        "HideEyeSaw Policy",
        "Versioned authorization and control rule. "
        "subject/resource are selectors (Prompt 07 subject_selector/resource_selector).",
        "policy",
        lifecycle,
        [
            "policy_type",
            "subject",
            "action",
            "resource",
            "effect",
            "conditions",
            "priority",
            "version",
            "created_by",
        ],
        {
            "policy_type": {"type": "string", "enum": policy_types},
            "subject": {
                "type": "string",
                "minLength": 1,
                "maxLength": 512,
                "description": "Subject selector (Prompt 07 subject_selector).",
            },
            "action": {"type": "string", "minLength": 1, "maxLength": 256},
            "resource": {
                "type": "string",
                "minLength": 1,
                "maxLength": 512,
                "description": "Resource selector (Prompt 07 resource_selector).",
            },
            "effect": {"type": "string", "enum": ["allow", "deny", "require_approval"]},
            "conditions": {"type": "object", "additionalProperties": True},
            "priority": {"type": "integer", "minimum": 0, "maximum": 1000000},
            "version": {"type": "string", "minLength": 1, "maxLength": 64},
            "created_by": {"type": "string", "minLength": 1, "maxLength": 256},
            "obligations": {
                "type": "array",
                "description": "Optional obligations attached to allow/require_approval.",
                "items": {"type": "object", "additionalProperties": True},
                "maxItems": 64,
            },
            "approval_requirement": {
                "type": "object",
                "description": "Optional structured approval requirement.",
                "additionalProperties": True,
            },
            "valid_from": {"$ref": f"{COMMON_REF}/timestamp"},
            "expires_at": {"$ref": f"{COMMON_REF}/timestamp"},
            "reason": {"type": "string", "minLength": 1, "maxLength": 2048},
        },
        [example],
    )
    dump(SCHEMAS / "policy/v1/policy.schema.json", schema)
    dump(SCHEMAS / "policy/v1/fixtures/valid-minimum.json", example)
    dump(
        SCHEMAS / "policy/v1/fixtures/invalid-effect.json",
        {**example, "effect": "bypass"},
    )
    write_compat("policy", example, "draft")


def build_preserved_contracts() -> None:
    fortress = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:hideeyesaw:schema:fortress-context:v1",
        "title": "HideEyeSaw Fortress Policy Context",
        "description": "Fortress gate evaluation context preserved from Prompt 02.",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema_version",
            "firmware_signed",
            "hash_valid",
            "hardware_compatible",
            "rollback_ready",
            "sandbox_isolation_enabled",
            "human_approval_present",
            "high_impact_action",
            "provenance_present",
            "audit_enabled",
            "prohibited_capability_requested",
        ],
        "properties": {
            "schema_version": {"type": "string", "const": "1.0.0"},
            "firmware_signed": {"type": "boolean"},
            "hash_valid": {"type": "boolean"},
            "hardware_compatible": {"type": "boolean"},
            "rollback_ready": {"type": "boolean"},
            "sandbox_isolation_enabled": {"type": "boolean"},
            "human_approval_present": {"type": "boolean"},
            "high_impact_action": {"type": "boolean"},
            "provenance_present": {"type": "boolean"},
            "audit_enabled": {"type": "boolean"},
            "prohibited_capability_requested": {"type": "boolean"},
        },
    }
    dump(SCHEMAS / "fortress-context/v1/fortress-context.schema.json", fortress)
    dump(
        SCHEMAS / "fortress-context/v1/fixtures/valid.json",
        {
            "schema_version": "1.0.0",
            "firmware_signed": True,
            "hash_valid": True,
            "hardware_compatible": True,
            "rollback_ready": True,
            "sandbox_isolation_enabled": True,
            "human_approval_present": True,
            "high_impact_action": True,
            "provenance_present": True,
            "audit_enabled": True,
            "prohibited_capability_requested": False,
        },
    )
    dump(
        SCHEMAS / "fortress-context/v1/fixtures/invalid-extra.json",
        {
            "schema_version": "1.0.0",
            "firmware_signed": True,
            "hash_valid": True,
            "hardware_compatible": True,
            "rollback_ready": True,
            "sandbox_isolation_enabled": True,
            "human_approval_present": True,
            "high_impact_action": True,
            "provenance_present": True,
            "audit_enabled": True,
            "prohibited_capability_requested": False,
            "bypass": True,
        },
    )

    swupdate = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:hideeyesaw:schema:swupdate-manifest:v1",
        "title": "HideEyeSaw SWUpdate Manifest",
        "description": "Signed update package install-time manifest contract from Prompt 02.",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema_version",
            "name",
            "version",
            "payload_sha256",
            "signature_present",
            "signature_valid",
            "hardware",
            "rollback_reference",
            "rollback_tested",
        ],
        "properties": {
            "schema_version": {"type": "string", "const": "1.0.0"},
            "name": {"type": "string", "minLength": 1},
            "version": {"type": "string", "minLength": 1},
            "payload_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
            "signature_present": {"type": "boolean"},
            "signature_valid": {"type": "boolean"},
            "hardware": {
                "type": "object",
                "additionalProperties": False,
                "required": ["board", "architecture"],
                "properties": {
                    "board": {"type": "string", "minLength": 1},
                    "architecture": {
                        "type": "string",
                        "enum": ["armv7", "aarch64", "x86_64", "riscv64"],
                    },
                    "min_revision": {"type": ["string", "null"]},
                },
            },
            "rollback_reference": {"type": "string", "minLength": 1},
            "rollback_tested": {"type": "boolean"},
        },
    }
    dump(SCHEMAS / "swupdate-manifest/v1/swupdate-manifest.schema.json", swupdate)
    dump(
        SCHEMAS / "swupdate-manifest/v1/fixtures/valid.json",
        {
            "schema_version": "1.0.0",
            "name": "hes-devkit-fw",
            "version": "0.1.0",
            "payload_sha256": SHA,
            "signature_present": True,
            "signature_valid": True,
            "hardware": {"board": "hes-devkit", "architecture": "aarch64", "min_revision": "rev-a"},
            "rollback_reference": "hes-devkit-fw-0.0.9",
            "rollback_tested": True,
        },
    )
    dump(
        SCHEMAS / "swupdate-manifest/v1/fixtures/invalid-unsigned.json",
        {
            "schema_version": "1.0.0",
            "name": "hes-devkit-fw",
            "version": "0.1.0",
            "payload_sha256": "0" * 64,
            "signature_present": False,
            "signature_valid": False,
            "hardware": {"board": "hes-devkit", "architecture": "aarch64", "min_revision": None},
            "rollback_reference": "none",
            "rollback_tested": False,
        },
    )


def remove_legacy() -> None:
    legacy_dirs = [
        SCHEMAS / "artifact" / "artifact.schema.json",
        SCHEMAS / "artifact" / "fixtures",
        SCHEMAS / "case" / "case.schema.json",
        SCHEMAS / "case" / "fixtures",
        SCHEMAS / "detection" / "detection.schema.json",
        SCHEMAS / "detection" / "fixtures",
        SCHEMAS / "device" / "device.schema.json",
        SCHEMAS / "device" / "fixtures",
        SCHEMAS / "evidence" / "evidence.schema.json",
        SCHEMAS / "evidence" / "fixtures",
        SCHEMAS / "policy" / "policy.schema.json",
        SCHEMAS / "policy" / "fixtures",
        SCHEMAS / "update" / "update.schema.json",
        SCHEMAS / "update" / "fixtures",
    ]
    import shutil

    for path in legacy_dirs:
        if path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)


def main() -> None:
    dump(SCHEMAS / "common/v1/definitions.schema.json", common_defs())
    build_artifacts()
    build_evidence()
    build_detection()
    build_timeline()
    build_case()
    build_device()
    build_update()
    build_job()
    build_policy()
    build_preserved_contracts()
    remove_legacy()
    print("generated Prompt 03 schemas and fixtures")


if __name__ == "__main__":
    main()
