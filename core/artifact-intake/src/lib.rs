//! HideEyeSaw secure multi-format artifact intake.
//!
//! Identifies, validates, hashes, classifies, quarantines, and normalizes
//! authorized inputs without executing imported content.
//!
//! Preserves the Prompt 02 [`intake_artifact`] / [`ArtifactRecord`] API used by
//! `hideeyesaw-evidence`, adds the Prompt 06 pipeline for EVTX, JSON, XML,
//! ZIP, CSV, and directory intake with quarantine and normalized manifests,
//! and Prompt 08 authorized EVTX normalize/export ([`normalize`]).

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::needless_pass_by_value,
    clippy::module_name_repetitions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::manual_let_else,
    clippy::redundant_closure_for_method_calls,
    clippy::option_if_let_else,
    clippy::items_after_statements,
    clippy::unnested_or_patterns,
    clippy::assigning_clones,
    clippy::default_trait_access,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::unnecessary_wraps
)]

pub mod commands;
pub mod custody;
pub mod detect;
pub mod error;
pub mod formats;
pub mod guard;
pub mod hash;
pub mod legacy;
pub mod lifecycle;
pub mod limits;
pub mod manifest;
pub mod normalize;
pub mod path_safety;
pub mod pipeline;
pub mod quarantine;
pub mod source;
pub mod types;
pub mod vault_bridge;

pub use commands::{run_command, CommandResult, IntakeCommand};
pub use error::{IntakeError, QuarantineReason, XmlPolicyClass};
pub use hash::sha256_hex;
pub use legacy::{intake_artifact, ArtifactRecord, Provenance};
pub use lifecycle::{assert_intake_transition, IntakeLifecycle, IntakeState};
pub use limits::{compression_ratio_exceeded, IntakeLimits};
pub use manifest::{
    base_manifest, IntakeManifest, ManifestBuilder, ManifestChildEntry, ManifestKind,
};
pub use path_safety::normalize_relative;
pub use pipeline::{authorization_database, intake, IntakeBundle, IntakeConfig};
pub use quarantine::{
    QuarantineRecord, QuarantineReport, QuarantineRequest, QuarantineStore, ReviewAuthorization,
    ReviewStatus,
};
pub use types::*;
