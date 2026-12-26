//! HideEyeSaw domain model: entities, lifecycle, sealing, and persistence boundaries.
//!
//! JSON Schema Draft 2020-12 documents under `schemas/` are the single source of truth.
//! This crate provides Rust models and enforcement aligned to those contracts.

#![forbid(unsafe_code)]

pub mod audit;
pub mod canonical;
pub mod common;
pub mod entities;
pub mod error;
pub mod hash;
pub mod ids;
pub mod lifecycle;
pub mod migration;
pub mod sealing;
pub mod store;

pub use audit::{AuditEvent, AuditLog, AuditOutcome};
pub use canonical::{canonicalize, sha256_canonical, sort_value};
pub use common::{
    require_utc, Confidence, EntityEnvelope, ErrorObject, Labels, Metadata, Priority, Provenance,
    ResourceLimits, SchemaVersion, Severity, SCHEMA_VERSION,
};
pub use entities::{compare_timeline, *};
pub use error::DomainError;
pub use hash::Sha256Hex;
pub use ids::EntityId;
pub use lifecycle::{
    assert_artifact_transition, assert_case_transition, assert_detection_transition,
    assert_device_transition, assert_evidence_transition, assert_job_transition,
    assert_policy_transition, assert_timeline_transition, assert_update_transition,
    record_transition, LifecycleTransition,
};
pub use migration::{identity_migrate, MigrationResult};
pub use sealing::{assert_sealed_immutable, build_correction, seal_evidence};
pub use store::EvidenceStore;
