//! Safe format parsers — content is treated only as data; never executed.

pub mod csv;
pub mod directory;
pub mod evtx;
pub mod json;
pub mod xml;
pub mod zip;

use crate::error::{IntakeError, QuarantineReason};
use crate::limits::IntakeLimits;
use crate::manifest::IntakeManifest;
use serde_json::Map;
use serde_json::Value;
use std::cell::Cell;
use std::path::Path;
use std::time::Instant;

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

    /// Test helper constructor.
    #[must_use]
    pub fn for_tests(limits: &'a IntakeLimits, temp_root: &'a Path, started: Instant) -> Self {
        Self::new(limits, temp_root, started)
    }

    /// Fail when processing time exceeds the configured limit.
    ///
    /// # Errors
    /// Returns [`IntakeError::Timeout`] when the deadline has passed.
    pub fn check_timeout(&self) -> Result<(), IntakeError> {
        if self.started.elapsed().as_secs() > self.limits.max_processing_time_seconds {
            return Err(IntakeError::Timeout {
                seconds: self.limits.max_processing_time_seconds,
            });
        }
        Ok(())
    }

    /// Account working-set memory; fail closed when the ceiling is exceeded.
    ///
    /// # Errors
    /// Returns a memory-limit quarantine error.
    pub fn account_memory(&self, bytes: u64, label: &str) -> Result<(), IntakeError> {
        let next = self.memory_used.get().checked_add(bytes).ok_or_else(|| {
            IntakeError::quarantine_rule(
                QuarantineReason::MemoryLimitExceeded,
                format!("memory accounting overflow while allocating {label}"),
                "max_memory_bytes",
            )
        })?;
        if next > self.limits.max_memory_bytes {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::MemoryLimitExceeded,
                format!("parser memory exceeds max_memory_bytes while allocating {label}"),
                "max_memory_bytes",
            ));
        }
        self.memory_used.set(next);
        Ok(())
    }

    /// Account temporary storage usage (ZIP extract, etc.).
    ///
    /// # Errors
    /// Returns a size-limit quarantine error.
    pub fn account_temp_storage(&self, bytes: u64, label: &str) -> Result<(), IntakeError> {
        let next = self.temp_used.get().checked_add(bytes).ok_or_else(|| {
            IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                format!("temporary storage accounting overflow while writing {label}"),
                "max_temporary_storage_bytes",
            )
        })?;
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

    /// Current accounted memory bytes (tests / diagnostics).
    #[must_use]
    pub fn memory_used(&self) -> u64 {
        self.memory_used.get()
    }

    /// Current accounted temporary storage bytes.
    #[must_use]
    pub fn temp_used(&self) -> u64 {
        self.temp_used.get()
    }
}
