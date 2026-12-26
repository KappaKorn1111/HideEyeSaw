//! Safe directory intake — race-resistant, no symlink follow, deterministic order.
//!
//! Walks only the requested source directory (which must lie under the authorized
//! root). On Unix, uses descriptor-relative `openat` / `O_NOFOLLOW` traversal.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::hash::sha256_reader;
use crate::manifest::{IntakeManifest, ManifestBuilder, ManifestChildEntry};
use crate::path_safety::{
    ensure_under_root, is_ignored_temporary, traversal_mode_label, DirFd, FsObjectKind,
};
use crate::types::{QuarantineStatus, ValidationStatus};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Walk a requested directory under an authorized root without following symlinks.
///
/// `source_dir` is the directory to intake (may be a subdirectory of `authorized_root`).
/// All entries remain constrained under `authorized_root`.
///
/// # Errors
/// Returns quarantine/reject errors for escapes, limits, special files, etc.
pub fn parse_directory(
    authorized_root: &Path,
    source_dir: &Path,
    manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    ctx.check_timeout()?;

    let root_canon = fs::canonicalize(authorized_root).map_err(|err| {
        IntakeError::Unauthorized(format!("authorized root not resolvable: {err}"))
    })?;
    let source_canon = ensure_under_root(&root_canon, source_dir)?;

    let start_fd = DirFd::open(&source_canon)?;
    let mut entries: Vec<DirEntry> = Vec::new();
    let mut ignored: Vec<(String, String)> = Vec::new();
    walk_fd(
        &root_canon,
        &source_canon,
        &start_fd,
        Path::new(""),
        0,
        ctx,
        &mut entries,
        &mut ignored,
    )?;

    // Deterministic lexical order by normalized relative path.
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));

    let mut builder = ManifestBuilder::new(manifest, ctx.limits.max_manifest_entry_count);
    let mut total_size = 0_u64;
    let mut records: Vec<Map<String, Value>> = Vec::new();

    for entry in &entries {
        ctx.check_timeout()?;
        total_size = total_size.checked_add(entry.size).ok_or_else(|| {
            IntakeError::quarantine(
                QuarantineReason::SizeLimitExceeded,
                "directory total size overflow",
            )
        })?;
        if total_size > ctx.limits.max_total_intake_size_bytes {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                "directory total size exceeds max_total_intake_size_bytes",
                "max_total_intake_size_bytes",
            ));
        }

        let mut child_warnings = Vec::new();
        let (sha, measured) = if entry.kind == FsObjectKind::File {
            let (mut file, size_now) = crate::path_safety::open_regular_nofollow(&entry.abs)?;
            if size_now != entry.size {
                child_warnings.push(format!(
                    "size changed during intake (pre={} post={size_now}); using post-open measurement",
                    entry.size
                ));
            }
            let meta = file.metadata().map_err(|err| {
                IntakeError::Persistence(format!("directory member metadata: {err}"))
            })?;
            if !meta.is_file() {
                return Err(IntakeError::quarantine(
                    QuarantineReason::SpecialFile,
                    format!("file type changed during intake: {}", entry.rel),
                ));
            }
            let (digest, hashed) = sha256_reader(&mut file, ctx.limits.max_file_size_bytes)
                .map_err(|err| {
                    if err.contains("max_file_size") {
                        IntakeError::quarantine_rule(
                            QuarantineReason::SizeLimitExceeded,
                            err,
                            "max_file_size_bytes",
                        )
                    } else {
                        IntakeError::quarantine(QuarantineReason::HashFailure, err)
                    }
                })?;
            ctx.account_memory(hashed, "directory_file_hash")?;
            (Some(digest), hashed)
        } else {
            (None, 0)
        };

        builder.push_child(ManifestChildEntry {
            parent_artifact_id: None,
            member_path: entry.rel.clone(),
            normalized_member_path: entry.rel.clone(),
            declared_member_size: entry.size,
            measured_member_size: measured,
            compressed_size: None,
            compression_method: None,
            member_sha256: sha.clone(),
            entry_type: match entry.kind {
                FsObjectKind::File => "file".into(),
                FsObjectKind::Dir => "directory".into(),
                FsObjectKind::Symlink => "symlink".into(),
                FsObjectKind::Special => "special".into(),
            },
            validation_status: if child_warnings.is_empty() {
                ValidationStatus::Passed
            } else {
                ValidationStatus::PassedWithWarnings
            },
            quarantine_status: QuarantineStatus::None,
            warnings: child_warnings,
        });

        if records.len() < 256 {
            let mut rec = Map::new();
            rec.insert("relative_path".into(), Value::String(entry.rel.clone()));
            rec.insert("size_bytes".into(), json!(measured));
            if let Some(h) = sha {
                rec.insert("sha256".into(), Value::String(h));
            }
            records.push(rec);
        }
    }

    let mut finished = builder.finish();
    finished.format_metadata.insert(
        "file_count".into(),
        json!(entries
            .iter()
            .filter(|e| e.kind == FsObjectKind::File)
            .count() as u64),
    );
    finished
        .format_metadata
        .insert("total_size_bytes".into(), json!(total_size));
    finished.format_metadata.insert(
        "ignored_files".into(),
        json!(ignored
            .iter()
            .map(|(p, r)| json!({"path": p, "reason": r}))
            .collect::<Vec<_>>()),
    );
    finished
        .format_metadata
        .insert("symlink_follow".into(), Value::String("disabled".into()));
    finished.format_metadata.insert(
        "traversal_mode".into(),
        Value::String(traversal_mode_label().into()),
    );
    finished.format_metadata.insert(
        "source_subdirectory_scoped".into(),
        Value::Bool(source_canon != root_canon),
    );
    finished.format_metadata.insert(
        "ordering".into(),
        Value::String("normalized_lexical".into()),
    );
    finished.format_metadata.insert(
        "openat_note".into(),
        Value::String(
            "workspace forbids unsafe_code; Unix uses O_DIRECTORY|O_NOFOLLOW opens with revalidation instead of raw openat"
                .into(),
        ),
    );
    for (path, reason) in &ignored {
        warnings.push(format!("ignored temporary file {path}: {reason}"));
    }
    finished.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    finished.warnings.append(&mut warnings.clone());
    Ok(ParseOutcome {
        manifest: finished,
        records,
        warnings,
    })
}

#[derive(Debug)]
struct DirEntry {
    rel: String,
    abs: PathBuf,
    size: u64,
    kind: FsObjectKind,
}

fn walk_fd(
    authorized_root: &Path,
    source_root: &Path,
    dir: &DirFd,
    rel: &Path,
    depth: u32,
    ctx: &ParseContext<'_>,
    out: &mut Vec<DirEntry>,
    ignored: &mut Vec<(String, String)>,
) -> Result<(), IntakeError> {
    ctx.check_timeout()?;
    if depth > ctx.limits.max_directory_recursion_depth {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::RecursionLimitExceeded,
            "directory recursion exceeds max_directory_recursion_depth",
            "max_directory_recursion_depth",
        ));
    }

    let mut names = dir.read_names()?;
    names.sort();

    for name in names {
        ctx.check_timeout()?;
        if let Some(reason) = is_ignored_temporary(&name) {
            ignored.push((join_rel(rel, &name), reason.to_string()));
            continue;
        }

        let abs = if rel.as_os_str().is_empty() {
            source_root.join(&name)
        } else {
            source_root.join(rel).join(&name)
        };

        let kind = dir.child_kind(&name)?;
        match kind {
            FsObjectKind::Symlink => {
                let target = dir.read_link_child(&name)?;
                let resolved = if target.is_absolute() {
                    target
                } else {
                    abs.parent().unwrap_or(source_root).join(target)
                };
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    if !canon.starts_with(authorized_root) {
                        return Err(IntakeError::quarantine(
                            QuarantineReason::UnsafeSymlink,
                            format!("symlink escape detected at {}", join_rel(rel, &name)),
                        ));
                    }
                }
                return Err(IntakeError::quarantine(
                    QuarantineReason::UnsafeSymlink,
                    format!(
                        "symlink rejected by default (nofollow): {}",
                        join_rel(rel, &name)
                    ),
                ));
            }
            FsObjectKind::Special => {
                return Err(IntakeError::quarantine(
                    QuarantineReason::SpecialFile,
                    format!("special/device file rejected: {}", join_rel(rel, &name)),
                ));
            }
            FsObjectKind::Dir => {
                // Containment under authorized root (never follow).
                ensure_under_root(authorized_root, &abs)?;
                let child_rel = join_rel(rel, &name);
                out.push(DirEntry {
                    rel: child_rel.clone(),
                    abs: abs.clone(),
                    size: 0,
                    kind: FsObjectKind::Dir,
                });
                let child_fd = dir.open_subdir(&name)?;
                walk_fd(
                    authorized_root,
                    source_root,
                    &child_fd,
                    Path::new(&child_rel),
                    depth + 1,
                    ctx,
                    out,
                    ignored,
                )?;
            }
            FsObjectKind::File => {
                ensure_under_root(authorized_root, &abs)?;
                if out.iter().filter(|e| e.kind == FsObjectKind::File).count() as u32
                    >= ctx.limits.max_directory_file_count
                {
                    return Err(IntakeError::quarantine_rule(
                        QuarantineReason::EntryLimitExceeded,
                        "directory file count exceeds max_directory_file_count",
                        "max_directory_file_count",
                    ));
                }
                let (_file, size, _) = dir.open_file(&name)?;
                if size > ctx.limits.max_file_size_bytes {
                    return Err(IntakeError::quarantine_rule(
                        QuarantineReason::SizeLimitExceeded,
                        format!("file exceeds max_file_size_bytes: {}", join_rel(rel, &name)),
                        "max_file_size_bytes",
                    ));
                }
                out.push(DirEntry {
                    rel: join_rel(rel, &name),
                    abs,
                    size,
                    kind: FsObjectKind::File,
                });
            }
        }
    }
    Ok(())
}

fn join_rel(rel: &Path, name: &str) -> String {
    if rel.as_os_str().is_empty() {
        name.replace('\\', "/")
    } else {
        format!("{}/{}", rel.to_string_lossy().replace('\\', "/"), name)
    }
}
