//! Safe format parsers — content is treated only as data; never executed.

pub mod csv;
pub mod directory;
pub mod evtx;
pub mod json;
pub mod xml;
pub mod zip;

use crate::limits::IntakeLimits;
use crate::manifest::IntakeManifest;
use serde_json::Map;
use serde_json::Value;

/// Result of a successful format parse (warnings preserved).
#[derive(Debug)]
pub struct ParseOutcome {
    /// Updated manifest with format metadata and children.
    pub manifest: IntakeManifest,
    /// Format-specific normalized records (bounded).
    pub records: Vec<Map<String, Value>>,
    /// Warnings that must not be discarded.
    pub warnings: Vec<String>,
}

/// Shared parse context.
#[derive(Debug, Clone)]
pub struct ParseContext<'a> {
    /// Resource limits.
    pub limits: &'a IntakeLimits,
    /// Temporary isolation directory for extracted members.
    pub temp_root: &'a std::path::Path,
}
