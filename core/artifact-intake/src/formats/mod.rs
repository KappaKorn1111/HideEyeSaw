//! Safe format parsers — content is treated only as data; never executed.

mod binxml;
pub mod csv;
pub mod directory;
pub mod evtx;
pub mod json;
pub mod xml;
pub mod zip;

use crate::error::{IntakeError, QuarantineReason};
use crate::limits::IntakeLimits;
use crate::manifest::IntakeManifest;
use serde_json::{json, Map, Value};
use std::cell::Cell;
use std::path::Path;
use std::time::{Duration, Instant};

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

/// Shared parse context with continuous limit enforcement.
#[derive(Debug)]
pub struct ParseContext<'a> {
    /// Resource limits.
    pub limits: &'a IntakeLimits,
    /// Temporary isolation directory for extracted members.
    pub temp_root: &'a Path,
    /// Intake start time for continuous timeout checks.
    pub started: Instant,
    /// Bytes accounted against `max_memory_bytes`.
    memory_used: Cell<u64>,
    /// Bytes accounted against `max_temporary_storage_bytes`.
    temp_used: Cell<u64>,
}

impl<'a> ParseContext<'a> {
    /// Construct a parse context for pipeline use.
    #[must_use]
    pub fn new(limits: &'a IntakeLimits, temp_root: &'a Path, started: Instant) -> Self {
        Self {
            limits,
            temp_root,
            started,
            memory_used: Cell::new(0),
            temp_used: Cell::new(0),
        }
    }

    /// Fail when processing time exceeds the configured limit.
    ///
    /// # Errors
    /// Returns [`IntakeError::Timeout`] when the deadline has passed.
    pub fn check_timeout(&self) -> Result<(), IntakeError> {
        let seconds = self.limits.max_processing_time_seconds;
        if self.started.elapsed() > Duration::from_secs(seconds) {
            return Err(IntakeError::Timeout { seconds });
        }
        Ok(())
    }

    /// Charge memory that stays allocated for the rest of the job.
    ///
    /// # Errors
    /// Returns a memory-limit error when the ceiling would be exceeded.
    pub fn account_memory(&self, bytes: u64, label: &str) -> Result<(), IntakeError> {
        let next = self.memory_used.get().saturating_add(bytes);
        if next > self.limits.max_memory_bytes {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::MemoryLimitExceeded,
                format!("working set exceeds max_memory_bytes while allocating {label}"),
                "max_memory_bytes",
            ));
        }
        self.memory_used.set(next);
        Ok(())
    }

    /// Charge temporary storage before it is written.
    ///
    /// # Errors
    /// Returns a size-limit quarantine error.
    pub fn account_temp_storage(&self, bytes: u64, label: &str) -> Result<(), IntakeError> {
        let next = self.temp_used.get().saturating_add(bytes);
        if next > self.limits.max_temporary_storage_bytes {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                format!(
                    "temporary storage exceeds max_temporary_storage_bytes while writing {label}"
                ),
                "max_temporary_storage_bytes",
            ));
        }
        self.temp_used.set(next);
        Ok(())
    }
}

/// Largest number of records returned to the caller; totals stay in the manifest.
pub(crate) const MAX_PROJECTED_RECORDS: usize = 256;

/// Record how many parsed records were returned out of the total.
pub(crate) fn note_projection(manifest: &mut IntakeManifest, projected: usize, total: u64) {
    manifest.format_metadata.insert(
        "record_projection".into(),
        json!({
            "returned": projected,
            "total": total,
            "truncated": (projected as u64) < total,
        }),
    );
}
