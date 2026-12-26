//! Safe directory intake — descriptor-relative, no symlink follow, deterministic.
//!
//! Each file is classified, opened, and hashed in one step from the descriptor
//! of its parent directory; no path is looked up a second time.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{note_projection, ParseContext, ParseOutcome, MAX_PROJECTED_RECORDS};
use crate::manifest::{IntakeManifest, ManifestBuilder, ManifestChildEntry};
use crate::path_safety::{is_ignored_temporary, traversal_mode_label, DirFd, FsObjectKind};
use crate::types::{QuarantineStatus, ValidationStatus};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Approximate retained size of one manifest child besides its path.
const CHILD_ENTRY_BYTES: u64 = 512;

/// A directory failure, naming the child that caused it when there is one.
#[derive(Debug)]
pub struct DirectoryError {
    /// Relative path of the rejected child.
    pub child: Option<String>,
    /// Underlying failure.
    pub error: IntakeError,
}

impl From<IntakeError> for DirectoryError {
    fn from(error: IntakeError) -> Self {
        Self { child: None, error }
    }
}

/// Walk an open source directory.
///
/// # Errors
/// Returns quarantine errors for symlinks, special files, limits, unreadable
/// entries, and files modified during the walk.
pub fn parse_directory(
    source: &DirFd,
    manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, DirectoryError> {
    let mut walk = Walk {
        ctx,
        builder: ManifestBuilder::new(manifest, ctx.limits.max_manifest_entry_count),
        records: Vec::new(),
        ignored: Vec::new(),
        files: 0,
        total_size: 0,
    };
    walk.directory(source, "", 1)?;

    let warnings: Vec<String> = walk
        .ignored
        .iter()
        .map(|(path, reason)| format!("ignored temporary file {path}: {reason}"))
        .collect();
    let mut manifest = walk.builder.finish();
    note_projection(&mut manifest, walk.records.len(), u64::from(walk.files));
    for (key, value) in [
        ("file_count", json!(walk.files)),
        ("total_size_bytes", json!(walk.total_size)),
        (
            "ignored_files",
            walk.ignored
                .iter()
                .map(|(path, reason)| json!({"path": path, "reason": reason}))
                .collect(),
        ),
        ("symlink_follow", json!("disabled")),
        ("traversal_mode", json!(traversal_mode_label())),
        ("ordering", json!("normalized_lexical")),
    ] {
        manifest.format_metadata.insert(key.into(), value);
    }
    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    Ok(ParseOutcome {
        manifest,
        records: walk.records,
        warnings,
    })
}

struct Walk<'c> {
    ctx: &'c ParseContext<'c>,
    builder: ManifestBuilder,
    records: Vec<Map<String, Value>>,
    ignored: Vec<(String, &'static str)>,
    files: u32,
    total_size: u64,
}

impl Walk<'_> {
    fn directory(&mut self, dir: &DirFd, prefix: &str, depth: u32) -> Result<(), DirectoryError> {
        self.ctx.check_timeout()?;
        let mut names = dir.read_names(self.ctx.limits.max_manifest_entry_count)?;
        names.sort();
        for name in names {
            self.ctx.check_timeout()?;
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let blame = |error| DirectoryError {
                child: Some(path.clone()),
                error,
            };
            // Classify before the ignore rules so a link cannot hide behind one.
            let kind = dir.child_kind(&name).map_err(blame)?;
            match kind {
                FsObjectKind::File => {
                    if let Some(reason) = is_ignored_temporary(&name) {
                        self.ignored.push((path, reason));
                        continue;
                    }
                    self.file(dir, &name, &path).map_err(blame)?;
                }
                FsObjectKind::Dir => {
                    if depth > self.ctx.limits.max_directory_recursion_depth {
                        return Err(blame(IntakeError::quarantine_rule(
                            QuarantineReason::RecursionLimitExceeded,
                            "directory recursion exceeds max_directory_recursion_depth",
                            "max_directory_recursion_depth",
                        )));
                    }
                    let child = dir.open_subdir(&name).map_err(blame)?;
                    self.push(&path, "directory", 0, None).map_err(blame)?;
                    self.directory(&child, &path, depth + 1)
                        .map_err(|err| DirectoryError {
                            child: err.child.or(Some(path)),
                            error: err.error,
                        })?;
                }
                FsObjectKind::Symlink => {
                    return Err(blame(IntakeError::quarantine(
                        QuarantineReason::UnsafeSymlink,
                        format!("symlink rejected without following: {path}"),
                    )));
                }
                FsObjectKind::Special => {
                    return Err(blame(IntakeError::quarantine(
                        QuarantineReason::SpecialFile,
                        format!("special or device file rejected: {path}"),
                    )));
                }
            }
        }
        Ok(())
    }

    fn file(&mut self, dir: &DirFd, name: &str, path: &str) -> Result<(), IntakeError> {
        let limits = self.ctx.limits;
        if self.files >= limits.max_directory_file_count {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                "directory file count exceeds max_directory_file_count",
                "max_directory_file_count",
            ));
        }
        let mut hasher = Sha256::new();
        let mut total = self.total_size;
        let size = dir
            .open_file(name)?
            .read_stable(limits.max_file_size_bytes, |chunk| {
                self.ctx.check_timeout()?;
                total = total.saturating_add(chunk.len() as u64);
                if total > limits.max_total_intake_size_bytes {
                    return Err(IntakeError::quarantine_rule(
                        QuarantineReason::SizeLimitExceeded,
                        "directory total size exceeds max_total_intake_size_bytes",
                        "max_total_intake_size_bytes",
                    ));
                }
                hasher.update(chunk);
                Ok(())
            })?;
        self.files += 1;
        self.total_size = total;
        let digest = hex::encode(hasher.finalize());
        self.push(path, "file", size, Some(digest.clone()))?;
        if self.records.len() < MAX_PROJECTED_RECORDS {
            self.records.push(Map::from_iter([
                ("relative_path".to_string(), json!(path)),
                ("size_bytes".to_string(), json!(size)),
                ("sha256".to_string(), json!(digest)),
            ]));
        }
        Ok(())
    }

    fn push(
        &mut self,
        path: &str,
        entry_type: &str,
        size: u64,
        sha256: Option<String>,
    ) -> Result<(), IntakeError> {
        self.ctx
            .account_memory(CHILD_ENTRY_BYTES + 2 * path.len() as u64, "directory_entry")?;
        self.builder.push_child(ManifestChildEntry {
            parent_artifact_id: None,
            member_path: path.to_string(),
            normalized_member_path: path.to_string(),
            declared_member_size: size,
            measured_member_size: size,
            compressed_size: None,
            compression_method: None,
            member_sha256: sha256,
            entry_type: entry_type.into(),
            validation_status: ValidationStatus::Passed,
            quarantine_status: QuarantineStatus::None,
            warnings: Vec::new(),
        })
    }
}
