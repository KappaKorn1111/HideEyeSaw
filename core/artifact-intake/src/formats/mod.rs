//! Safe format parsers — content is treated only as data; never executed.

pub(crate) mod binxml;
pub mod csv;
pub mod directory;
pub mod evtx;
pub mod json;
pub mod xml;
pub mod zip;

use crate::error::{clip, IntakeError};
use crate::guard::ResourceGuard;
use crate::limits::IntakeLimits;
use crate::manifest::IntakeManifest;
use serde_json::{Map, Value};
use std::path::Path;

/// Result of a successful format parse.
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
#[derive(Debug, Clone, Copy)]
pub struct ParseContext<'a> {
    /// Resource limits.
    pub limits: &'a IntakeLimits,
    /// Job resource accounting.
    pub guard: &'a ResourceGuard,
    /// Temporary isolation directory for extracted members.
    pub temp_root: &'a Path,
}

/// Warning list with a fixed ceiling; the number left out is always reported.
#[derive(Debug, Default)]
pub struct WarningLog {
    items: Vec<String>,
    omitted: u64,
}

impl WarningLog {
    const MAX: usize = 200;

    /// Record a warning.
    pub fn push(&mut self, text: impl AsRef<str>) {
        if self.items.len() < Self::MAX {
            self.items.push(clip(text.as_ref()));
        } else {
            self.omitted += 1;
        }
    }

    /// Finish, noting how many warnings did not fit.
    #[must_use]
    pub fn finish(mut self) -> Vec<String> {
        if self.omitted > 0 {
            self.items
                .push(format!("{} further warnings omitted", self.omitted));
        }
        self.items
    }
}

/// Normalized records, bounded by the manifest entry limit and the memory limit.
struct RecordLog<'a> {
    ctx: ParseContext<'a>,
    items: Vec<Map<String, Value>>,
    omitted: u64,
}

impl<'a> RecordLog<'a> {
    const fn new(ctx: ParseContext<'a>) -> Self {
        Self {
            ctx,
            items: Vec::new(),
            omitted: 0,
        }
    }

    fn push(&mut self, record: Map<String, Value>, cost: usize) -> Result<(), IntakeError> {
        if self.items.len() >= self.ctx.limits.max_manifest_entry_count as usize {
            self.omitted += 1;
            return Ok(());
        }
        self.ctx.guard.charge_memory(cost as u64)?;
        self.items.push(record);
        Ok(())
    }

    fn finish(self, warnings: &mut WarningLog) -> Vec<Map<String, Value>> {
        if self.omitted > 0 {
            warnings.push(format!(
                "{} normalized records omitted at max_manifest_entry_count; the original is complete",
                self.omitted
            ));
        }
        self.items
    }
}

fn check_file_size(bytes: &[u8], limits: &IntakeLimits) -> Result<(), IntakeError> {
    if bytes.len() as u64 > limits.max_file_size_bytes {
        return Err(IntakeError::quarantine_rule(
            crate::error::QuarantineReason::SizeLimitExceeded,
            "content exceeds max_file_size_bytes",
            "max_file_size_bytes",
        ));
    }
    Ok(())
}
