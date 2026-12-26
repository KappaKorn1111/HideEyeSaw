//! Safe ZIP intake — zip-bomb, traversal, symlink, encryption defenses.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::hash::sha256_hex;
use crate::limits::compression_ratio_exceeded;
use crate::manifest::{IntakeManifest, ManifestBuilder, ManifestChildEntry};
use crate::path_safety::{normalize_relative, path_depth};
use crate::types::{QuarantineStatus, ValidationStatus};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{copy, Read};
use std::path::Path;
use zip::read::ZipArchive;
use zip::result::ZipError;

/// Parse / inspect a ZIP archive without executing members.
///
/// Extracted members are written only under `ctx.temp_root` (isolated), never into
/// the trusted evidence store.
///
/// # Errors
/// Returns quarantine errors for bombs, traversal, encryption, etc.
pub fn parse_zip(
    bytes: &[u8],
    manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
    allow_encrypted: bool,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    if bytes.len() as u64 > ctx.limits.max_zip_archive_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "ZIP archive exceeds max_zip_archive_size_bytes",
            "max_zip_archive_size_bytes",
        ));
    }

    let cursor = std::io::Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(map_zip_open_err)?;

    let entry_count = archive.len();
    if entry_count as u32 > ctx.limits.max_zip_entry_count {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::EntryLimitExceeded,
            "ZIP entry count exceeds max_zip_entry_count",
            "max_zip_entry_count",
        ));
    }

    let extract_root = ctx.temp_root.join("zip-extract");
    fs::create_dir_all(&extract_root)
        .map_err(|err| IntakeError::Persistence(format!("zip temp mkdir: {err}")))?;

    let mut builder = ManifestBuilder::new(manifest, ctx.limits.max_manifest_entry_count);
    let mut seen_paths = BTreeSet::new();
    let mut total_uncompressed = 0_u64;
    let mut encrypted_seen = false;
    ctx.account_memory(bytes.len() as u64, "zip_input_buffer")?;

    // Deterministic order by index then sort children later by normalized path.
    for i in 0..entry_count {
        ctx.check_timeout()?;
        // Probe encryption via by_index without holding a concurrent raw borrow.
        let open_result = archive.by_index(i);
        let file = match open_result {
            Ok(f) => f,
            Err(ZipError::UnsupportedArchive(msg)) if msg == ZipError::PASSWORD_REQUIRED => {
                encrypted_seen = true;
                if !allow_encrypted {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::EncryptedArchive,
                        format!("encrypted ZIP entry not authorized at index {i}"),
                    ));
                }
                warnings.push(format!(
                    "encrypted entry authorized but not decrypted at intake: index-{i}"
                ));
                continue;
            }
            Err(err) => {
                return Err(IntakeError::quarantine(
                    QuarantineReason::MalformedZip,
                    format!("ZIP entry read failed: {err}"),
                ));
            }
        };

        let raw_name = file.name().to_string();
        let compression_method = format!("{:?}", file.compression());

        // Symlink / special detection via unix mode when present.
        if is_symlink_entry(&file) {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                format!("ZIP symlink entry rejected: {raw_name}"),
            ));
        }
        if is_device_entry(&file) {
            return Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                format!("ZIP device/special entry rejected: {raw_name}"),
            ));
        }

        let normalized = normalize_relative(&raw_name).map_err(|err| {
            // Remap path errors to zip context.
            match err {
                IntakeError::Quarantined { reason, detail, .. } => {
                    IntakeError::quarantine(reason, format!("ZIP member path: {detail}"))
                }
                other => other,
            }
        })?;

        if path_depth(&normalized) > ctx.limits.max_zip_path_depth {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::RecursionLimitExceeded,
                format!("ZIP path depth exceeds max_zip_path_depth: {normalized}"),
                "max_zip_path_depth",
            ));
        }

        if !seen_paths.insert(normalized.clone()) {
            return Err(IntakeError::quarantine(
                QuarantineReason::SuspiciousStructure,
                format!("duplicate normalized ZIP path: {normalized}"),
            ));
        }

        let declared = file.size();
        let compressed = file.compressed_size();

        // Compression ratio — only when compressed > 0; zero compressed handled explicitly.
        match compression_ratio_exceeded(declared, compressed, ctx.limits.max_zip_compression_ratio)
        {
            None => {
                if declared > 0 && compressed == 0 {
                    // Suspicious: claims uncompressed data with zero compressed size.
                    return Err(IntakeError::quarantine(
                        QuarantineReason::CompressionBomb,
                        format!(
                            "ZIP entry has zero compressed size with nonzero declared size: {normalized}"
                        ),
                    ));
                }
                // Zero/zero empty entry is fine.
            }
            Some(true) => {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::CompressionBomb,
                    format!("ZIP compression ratio exceeded for {normalized}"),
                    "max_zip_compression_ratio",
                ));
            }
            Some(false) => {}
        }

        if declared > ctx.limits.max_zip_entry_uncompressed_bytes {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                format!("ZIP entry uncompressed size exceeds limit: {normalized}"),
                "max_zip_entry_uncompressed_bytes",
            ));
        }

        total_uncompressed = total_uncompressed.checked_add(declared).ok_or_else(|| {
            IntakeError::quarantine(
                QuarantineReason::CompressionBomb,
                "ZIP total uncompressed size overflow",
            )
        })?;
        if total_uncompressed > ctx.limits.max_zip_uncompressed_size_bytes {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                "ZIP total uncompressed size exceeds max_zip_uncompressed_size_bytes",
                "max_zip_uncompressed_size_bytes",
            ));
        }

        let is_dir = file.is_dir() || normalized.ends_with('/');
        let mut measured = 0_u64;
        let mut member_hash = None;
        let mut entry_warnings = Vec::new();

        if !is_dir {
            // Extract to isolated temp only.
            let dest = safe_join(&extract_root, &normalized)?;
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| IntakeError::Persistence(format!("zip extract mkdir: {err}")))?;
            }
            let mut out = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map_err(|err| IntakeError::Persistence(format!("zip extract open: {err}")))?;

            // Stream with absolute expansion cap.
            let mut limited = file.take(
                ctx.limits
                    .max_zip_entry_uncompressed_bytes
                    .saturating_add(1),
            );
            let written = copy(&mut limited, &mut out).map_err(|err| {
                IntakeError::quarantine(
                    QuarantineReason::MalformedZip,
                    format!("ZIP extract failed for {normalized}: {err}"),
                )
            })?;
            ctx.check_timeout()?;
            if written > ctx.limits.max_zip_entry_uncompressed_bytes {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::CompressionBomb,
                    format!("ZIP entry expanded beyond absolute limit: {normalized}"),
                    "max_zip_entry_uncompressed_bytes",
                ));
            }
            ctx.account_temp_storage(written, &normalized)?;
            ctx.account_memory(written, &format!("zip_member:{normalized}"))?;
            measured = written;
            if measured != declared {
                entry_warnings.push(format!(
                    "declared size {declared} differs from measured {measured}"
                ));
            }
            let data = fs::read(&dest)
                .map_err(|err| IntakeError::Persistence(format!("zip rehash read: {err}")))?;
            member_hash = Some(sha256_hex(&data));
            // Never execute the extracted member — leave as inert bytes in temp.
            let _ = Path::new(&dest);
        }

        builder.push_child(ManifestChildEntry {
            parent_artifact_id: None,
            member_path: raw_name,
            normalized_member_path: normalized,
            declared_member_size: declared,
            measured_member_size: measured,
            compressed_size: Some(compressed),
            compression_method: Some(compression_method),
            member_sha256: member_hash,
            entry_type: if is_dir {
                "directory".into()
            } else {
                "file".into()
            },
            validation_status: if entry_warnings.is_empty() {
                ValidationStatus::Passed
            } else {
                ValidationStatus::PassedWithWarnings
            },
            quarantine_status: QuarantineStatus::None,
            warnings: entry_warnings,
        });
    }

    let mut finished = builder.finish();
    finished
        .format_metadata
        .insert("entry_count".into(), json!(entry_count as u64));
    finished
        .format_metadata
        .insert("total_uncompressed_bytes".into(), json!(total_uncompressed));
    finished.format_metadata.insert(
        "encrypted_entries_present".into(),
        Value::Bool(encrypted_seen),
    );
    finished
        .format_metadata
        .insert("extracted_to_trusted_store".into(), Value::Bool(false));
    finished.format_metadata.insert(
        "extract_isolation".into(),
        Value::String("temporary_quarantine_only".into()),
    );
    finished.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    finished.warnings.append(&mut warnings.clone());
    Ok(ParseOutcome {
        manifest: finished,
        records: Vec::new(),
        warnings,
    })
}

fn map_zip_open_err(err: ZipError) -> IntakeError {
    match err {
        ZipError::InvalidArchive(msg) => IntakeError::quarantine(
            QuarantineReason::MalformedZip,
            format!("invalid ZIP archive: {msg}"),
        ),
        ZipError::Io(io) => IntakeError::quarantine(
            QuarantineReason::MalformedZip,
            format!("ZIP I/O error (possibly truncated): {io}"),
        ),
        other => IntakeError::quarantine(
            QuarantineReason::MalformedZip,
            format!("ZIP open failed: {other}"),
        ),
    }
}

fn is_symlink_entry(file: &zip::read::ZipFile<'_>) -> bool {
    file.unix_mode()
        .is_some_and(|mode| mode & 0o170_000 == 0o120_000)
}

fn is_device_entry(file: &zip::read::ZipFile<'_>) -> bool {
    file.unix_mode().is_some_and(|mode| {
        let fmt = mode & 0o170_000;
        fmt == 0o020_000 || fmt == 0o060_000 || fmt == 0o010_000 || fmt == 0o140_000
    })
}

fn safe_join(root: &Path, normalized: &str) -> Result<std::path::PathBuf, IntakeError> {
    let joined = root.join(normalized);
    // Ensure still under root after join.
    let root_abs = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Some(parent) = joined.parent() {
        fs::create_dir_all(parent).ok();
    }
    // Soft check using cleaned components.
    let mut cleaned = root_abs.clone();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(IntakeError::quarantine(
                QuarantineReason::PathTraversal,
                "ZIP extract path escape",
            ));
        }
        cleaned.push(part);
    }
    Ok(cleaned)
}
