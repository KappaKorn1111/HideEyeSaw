//! HideEyeSaw local evidence vault.
//!
//! Provides content-addressed storage, metadata persistence, integrity verification,
//! chain-of-custody, duplicate detection, encryption-at-rest, and recovery workflows.
//! Domain schemas under `schemas/` remain the single source of truth for Artifact and
//! Evidence entities; this crate does not redefine those contracts.

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::needless_pass_by_value,
    clippy::unused_self,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::items_after_statements,
    clippy::manual_let_else,
    clippy::redundant_closure_for_method_calls
)]

pub mod blob;
pub mod chain;
pub mod commands;
pub mod encryption;
pub mod error;
pub mod hash_stream;
pub mod lifecycle;
pub mod metadata;
pub mod path_safety;
pub mod provenance;
pub mod types;
pub mod vault;

pub use blob::BlobStore;
pub use chain::{
    build_chain_event, export_chain_report, identify_break, rebuild_read_only_index,
    validate_chain, ChainValidationReport,
};
pub use commands::{run_command, VaultCommand};
pub use encryption::{
    decrypt_aead, encrypt_aead, EncryptionConfig, KeyMaterial, KeyProvider, MemoryKeyProvider,
    UnavailableKeyProvider, ALGORITHM_CHACHA20_POLY1305,
};
pub use error::VaultError;
pub use provenance::{build_vault_provenance, redact_source_reference};
pub use types::*;
pub use vault::{authorization_database, command_result, IngestRequest, IngestResult, Vault};
