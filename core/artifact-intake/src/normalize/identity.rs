//! Deterministic identifiers and raw-record hashing.

use sha2::{Digest, Sha256};

/// Parser name recorded on every normalized event.
pub const PARSER_NAME: &str = "hideeyesaw-evtx";
/// Parser version (semver). Changing this changes deterministic normalized_event_id values.
pub const PARSER_VERSION: &str = "1.0.0";
/// Schema version for normalized events / parse results.
pub const SCHEMA_VERSION: &str = "1.0.0";
/// Normalization version (ordering + field mapping contract).
pub const NORMALIZATION_VERSION: &str = "1.0.0";

/// SHA-256 hex of raw record bytes.
#[must_use]
pub fn raw_record_hash(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}

/// Deterministic normalized_event_id for the same artifact, parser, and configuration.
///
/// Inputs are joined with a length-prefixed encoding so values cannot collide across fields.
#[must_use]
pub fn normalized_event_id(
    source_artifact_id: &str,
    parser_version: &str,
    normalization_version: &str,
    config_fingerprint: &str,
    channel: Option<&str>,
    record_id: Option<&str>,
    source_offset: Option<u64>,
    source_order: u64,
    raw_record_hash: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    for part in [
        PARSER_NAME,
        parser_version,
        normalization_version,
        SCHEMA_VERSION,
        config_fingerprint,
        source_artifact_id,
        channel.unwrap_or(""),
        record_id.unwrap_or(""),
        &source_offset.map_or_else(String::new, |v| v.to_string()),
        &source_order.to_string(),
        raw_record_hash.unwrap_or(""),
    ] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
        hasher.update([0xff]);
    }
    hex::encode(hasher.finalize())
}

/// Fingerprint of parser configuration that affects normalization identity.
#[must_use]
pub(crate) fn config_fingerprint(
    include_event_data: bool,
    include_rendered_message: bool,
    max_event_data_size: u64,
    max_rendered_message_size: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update([
        u8::from(include_event_data),
        u8::from(include_rendered_message),
    ]);
    hasher.update(max_event_data_size.to_le_bytes());
    hasher.update(max_rendered_message_size.to_le_bytes());
    hex::encode(hasher.finalize())
}
