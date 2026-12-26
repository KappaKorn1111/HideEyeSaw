//! Safe directory intake — race-resistant, no symlink follow, deterministic order.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::hash::sha256_reader;
use crate::manifest::{IntakeManifest, ManifestBuilder, ManifestChildEntry};
use crate::path_safety::{
    ensure_under_root, is_ignored_temporary, object_kind, open_regular_nofollow, FsObjectKind,
};
use crate::types::{QuarantineStatus, ValidationStatus};
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Walk an authorized directory tree without following symlinks.
///
/// Uses nofollow opens and revalidation to resist TOCTOU substitution.
/// Paths are sorted for deterministic manifests.
///
/// # Errors
/// Returns quarantine/reject errors for escapes, limits, special files, etc.
pub fn parse_directory(
    authorized_root: &Path,
    manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    let root_canon = fs::canonicalize(authorized_root).map_err(|err| {
        IntakeError::Unauthorized(format!("authorized root not resolvable: {err}"))
    })?;
    ensure_under_root(&root_canon, &root_canon)?;

    let kind = object_kind(&root_canon)?;
    if kind != FsObjectKind::Dir {
        return Err(IntakeError::quarantine(
            QuarantineReason::SpecialFile,
            "authorized root is not a directory",
        ));
    }

    let mut entries: Vec<DirEntry> = Vec::new();
    let mut ignored: Vec<(String, String)> = Vec::new();
    walk(
        &root_canon,
        &root_canon,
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
            // Re-open with nofollow and revalidate type (TOCTOU).
            let (mut file, size_now) = open_regular_nofollow(&entry.abs)?;
            if size_now != entry.size {
                child_warnings.push(format!(
                    "size changed during intake (pre={} post={size_now}); using post-open measurement",
                    entry.size
                ));
            }
            // Revalidate kind has not become a symlink/special via replacement:
            // O_NOFOLLOW open already failed if replaced by symlink; check metadata.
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
        Value::String("nofollow_revalidate".into()),
    );
    finished.format_metadata.insert(
        "ordering".into(),
        Value::String("normalized_lexical".into()),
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

fn walk(
    root: &Path,
    dir: &Path,
    rel: &Path,
    depth: u32,
    ctx: &ParseContext<'_>,
    out: &mut Vec<DirEntry>,
    ignored: &mut Vec<(String, String)>,
) -> Result<(), IntakeError> {
    if depth > ctx.limits.max_directory_recursion_depth {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::RecursionLimitExceeded,
            "directory recursion exceeds max_directory_recursion_depth",
            "max_directory_recursion_depth",
        ));
    }

    // Read directory entries without following links.
    let mut names: Vec<PathBuf> = Vec::new();
    let rd = fs::read_dir(dir).map_err(|err| {
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            IntakeError::quarantine(
                QuarantineReason::UnauthorizedSource,
                format!("permission failure reading {}", dir.display()),
            )
        } else {
            IntakeError::Persistence(format!("read_dir failed: {err}"))
        }
    })?;
    for entry in rd {
        let entry = entry.map_err(|err| IntakeError::Persistence(format!("dir entry: {err}")))?;
        names.push(entry.path());
    }
    // Deterministic enumeration order.
    names.sort();

    for path in names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if let Some(reason) = is_ignored_temporary(&name) {
            let rel_path = join_rel(rel, &name);
            ignored.push((rel_path, reason.to_string()));
            continue;
        }

        // Containment check before classifying.
        ensure_under_root(root, &path)?;

        let kind = object_kind(&path)?;
        match kind {
            FsObjectKind::Symlink => {
                // Detect symlink escapes without following.
                let target = fs::read_link(&path).map_err(|err| {
                    IntakeError::quarantine(
                        QuarantineReason::UnsafeSymlink,
                        format!("broken or unreadable symlink {}: {err}", path.display()),
                    )
                })?;
                let resolved = if target.is_absolute() {
                    target
                } else {
                    path.parent().unwrap_or(dir).join(target)
                };
                // If target canonicalizes outside root, or cannot be validated, reject.
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    if !canon.starts_with(root) {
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
                let child_rel = join_rel(rel, &name);
                // Record directory node itself for manifest completeness.
                out.push(DirEntry {
                    rel: child_rel.clone(),
                    abs: path.clone(),
                    size: 0,
                    kind: FsObjectKind::Dir,
                });
                walk(
                    root,
                    &path,
                    Path::new(&child_rel),
                    depth + 1,
                    ctx,
                    out,
                    ignored,
                )?;
            }
            FsObjectKind::File => {
                if out.iter().filter(|e| e.kind == FsObjectKind::File).count() as u32
                    >= ctx.limits.max_directory_file_count
                {
                    return Err(IntakeError::quarantine_rule(
                        QuarantineReason::EntryLimitExceeded,
                        "directory file count exceeds max_directory_file_count",
                        "max_directory_file_count",
                    ));
                }
                let meta = fs::symlink_metadata(&path)
                    .map_err(|err| IntakeError::Persistence(format!("file metadata: {err}")))?;
                if meta.len() > ctx.limits.max_file_size_bytes {
                    return Err(IntakeError::quarantine_rule(
                        QuarantineReason::SizeLimitExceeded,
                        format!("file exceeds max_file_size_bytes: {}", join_rel(rel, &name)),
                        "max_file_size_bytes",
                    ));
                }
                out.push(DirEntry {
                    rel: join_rel(rel, &name),
                    abs: path,
                    size: meta.len(),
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
