//! Safe ZIP intake — zip-bomb, traversal, symlink, encryption defenses.
//!
//! Members are streamed to `member-<index>` files in the job's temporary
//! directory, so an archive-supplied name never becomes a filesystem path.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::limits::compression_ratio_exceeded;
use crate::manifest::{IntakeManifest, ManifestBuilder, ManifestChildEntry};
use crate::path_safety::{normalize_relative, path_depth};
use crate::types::{QuarantineStatus, ValidationStatus};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use zip::read::{ZipArchive, ZipFile};
use zip::result::ZipError;

const READ_CHUNK: usize = 64 * 1024;
const MODE_TYPE_MASK: u32 = 0o170_000;
const MODE_REGULAR: u32 = 0o100_000;
const MODE_DIRECTORY: u32 = 0o040_000;
const MODE_SYMLINK: u32 = 0o120_000;

/// Central-directory metadata for one member, validated before extraction.
struct Member {
    raw_name: String,
    path: String,
    declared: u64,
    compressed: u64,
    method: String,
    is_dir: bool,
}

/// Parse / inspect a ZIP archive without executing members.
///
/// # Errors
/// Returns quarantine errors for bombs, traversal, encryption, etc.
pub fn parse_zip(
    bytes: &[u8],
    manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
    allow_encrypted: bool,
) -> Result<ParseOutcome, IntakeError> {
    ctx.check_timeout()?;
    if bytes.len() as u64 > ctx.limits.max_zip_archive_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "ZIP archive exceeds max_zip_archive_size_bytes",
            "max_zip_archive_size_bytes",
        ));
    }
    // Checked before opening: the reader allocates per declared entry.
    check_entry_count(declared_entry_count(bytes), ctx)?;
    let mut archive = ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|err| malformed(format!("ZIP open failed: {err}")))?;
    let entry_count = archive.len();
    check_entry_count(entry_count as u64, ctx)?;

    let mut warnings = Vec::new();
    let mut builder = ManifestBuilder::new(manifest, ctx.limits.max_manifest_entry_count);
    let mut seen_paths = BTreeSet::new();
    let mut declared_total = 0_u64;
    let mut measured_total = 0_u64;
    let mut encrypted_entries = 0_u32;

    for index in 0..entry_count {
        ctx.check_timeout()?;
        let member = {
            let raw = archive
                .by_index_raw(index)
                .map_err(|err| malformed(format!("ZIP entry {index} unreadable: {err}")))?;
            inspect_member(&raw, ctx)?
        };
        if !seen_paths.insert(member.path.clone()) {
            return Err(IntakeError::quarantine(
                QuarantineReason::SuspiciousStructure,
                format!("duplicate normalized ZIP path: {}", member.path),
            ));
        }
        declared_total = declared_total.saturating_add(member.declared);
        check_total(declared_total, ctx)?;

        let mut entry_warnings = Vec::new();
        let mut measured = 0;
        let mut digest = None;
        let mut encrypted = false;
        match archive.by_index(index) {
            Ok(_) if member.is_dir => {}
            Ok(mut file) => {
                let dest = ctx.temp_root.join(format!("member-{index}"));
                let (size, hash) = extract(&mut file, &dest, &member, &mut measured_total, ctx)?;
                if size != member.declared {
                    entry_warnings.push(format!(
                        "declared size {} differs from measured {size}",
                        member.declared
                    ));
                }
                measured = size;
                digest = Some(hash);
            }
            Err(ZipError::UnsupportedArchive(reason)) if reason == ZipError::PASSWORD_REQUIRED => {
                if !allow_encrypted {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::EncryptedArchive,
                        format!("encrypted ZIP entry not authorized: {}", member.path),
                    ));
                }
                encrypted = true;
                encrypted_entries += 1;
                entry_warnings.push("encrypted; content not inspected or hashed".into());
            }
            Err(err) => {
                return Err(malformed(format!(
                    "ZIP entry {} unreadable: {err}",
                    member.path
                )));
            }
        }

        if !entry_warnings.is_empty() && !encrypted {
            warnings.push(format!("{}: {}", member.path, entry_warnings.join("; ")));
        }
        builder.push_child(ManifestChildEntry {
            parent_artifact_id: None,
            member_path: member.raw_name,
            normalized_member_path: member.path,
            declared_member_size: member.declared,
            measured_member_size: measured,
            compressed_size: Some(member.compressed),
            compression_method: Some(member.method),
            member_sha256: digest,
            entry_type: if member.is_dir { "directory" } else { "file" }.into(),
            validation_status: if entry_warnings.is_empty() {
                ValidationStatus::Passed
            } else {
                ValidationStatus::PassedWithWarnings
            },
            quarantine_status: QuarantineStatus::None,
            warnings: entry_warnings,
        })?;
    }
    if encrypted_entries > 0 {
        warnings.push(format!(
            "{encrypted_entries} encrypted ZIP entries authorized but not inspected"
        ));
    }

    let mut manifest = builder.finish();
    for (key, value) in [
        ("entry_count", json!(entry_count)),
        ("total_uncompressed_bytes", json!(measured_total)),
        ("encrypted_entries_present", json!(encrypted_entries > 0)),
        ("extracted_to_trusted_store", json!(false)),
        ("extract_isolation", json!("temporary_job_directory")),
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
        records: Vec::new(),
        warnings,
    })
}

/// Validate name, type, depth, and declared sizes from the central directory.
fn inspect_member(file: &ZipFile<'_>, ctx: &ParseContext<'_>) -> Result<Member, IntakeError> {
    let raw_name = file.name().to_string();
    // Names flagged as UTF-8 are decoded lossily by the reader; CP437 names never
    // produce a replacement character.
    if raw_name.contains(char::REPLACEMENT_CHARACTER)
        && std::str::from_utf8(file.name_raw()).is_err()
    {
        return Err(IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            format!("ZIP member name is not valid UTF-8: {raw_name}"),
        ));
    }
    match file.unix_mode().map_or(0, |mode| mode & MODE_TYPE_MASK) {
        0 | MODE_REGULAR | MODE_DIRECTORY => {}
        MODE_SYMLINK => {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                format!("ZIP symlink entry rejected: {raw_name}"),
            ));
        }
        _ => {
            return Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                format!("ZIP device/special entry rejected: {raw_name}"),
            ));
        }
    }
    let path = normalize_relative(&raw_name)?;
    if path_depth(&path) > ctx.limits.max_zip_path_depth {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::RecursionLimitExceeded,
            format!("ZIP path depth exceeds max_zip_path_depth: {path}"),
            "max_zip_path_depth",
        ));
    }

    let member = Member {
        raw_name,
        path,
        declared: file.size(),
        compressed: file.compressed_size(),
        method: format!("{:?}", file.compression()),
        is_dir: file.is_dir(),
    };
    if member.declared > ctx.limits.max_zip_entry_uncompressed_bytes {
        return Err(entry_too_large(&member));
    }
    check_ratio(member.declared, &member, ctx)?;
    Ok(member)
}

/// Stream one member to disk, enforcing every limit before each write.
fn extract(
    file: &mut ZipFile<'_>,
    dest: &Path,
    member: &Member,
    measured_total: &mut u64,
    ctx: &ParseContext<'_>,
) -> Result<(u64, String), IntakeError> {
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|err| IntakeError::Persistence(format!("zip extract open: {err}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; READ_CHUNK];
    let mut size = 0_u64;
    loop {
        ctx.check_timeout()?;
        let read = file
            .read(&mut buf)
            .map_err(|err| malformed(format!("ZIP extract failed for {}: {err}", member.path)))?;
        if read == 0 {
            break;
        }
        size += read as u64;
        *measured_total += read as u64;
        // Declared sizes are attacker-controlled; re-check against real output.
        if size > ctx.limits.max_zip_entry_uncompressed_bytes {
            return Err(entry_too_large(member));
        }
        check_ratio(size, member, ctx)?;
        check_total(*measured_total, ctx)?;
        ctx.account_temp_storage(read as u64, &member.path)?;
        hasher.update(&buf[..read]);
        out.write_all(&buf[..read])
            .map_err(|err| IntakeError::Persistence(format!("zip extract write: {err}")))?;
    }
    Ok((size, hex::encode(hasher.finalize())))
}

fn check_ratio(size: u64, member: &Member, ctx: &ParseContext<'_>) -> Result<(), IntakeError> {
    let exceeded = compression_ratio_exceeded(
        size,
        member.compressed,
        ctx.limits.max_zip_compression_ratio,
    )
    .unwrap_or(size > 0);
    if exceeded {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::CompressionBomb,
            format!("ZIP compression ratio exceeded for {}", member.path),
            "max_zip_compression_ratio",
        ));
    }
    Ok(())
}

fn check_total(total: u64, ctx: &ParseContext<'_>) -> Result<(), IntakeError> {
    if total > ctx.limits.max_zip_uncompressed_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "ZIP total uncompressed size exceeds max_zip_uncompressed_size_bytes",
            "max_zip_uncompressed_size_bytes",
        ));
    }
    Ok(())
}

fn check_entry_count(count: u64, ctx: &ParseContext<'_>) -> Result<(), IntakeError> {
    if count > u64::from(ctx.limits.max_zip_entry_count) {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::EntryLimitExceeded,
            "ZIP entry count exceeds max_zip_entry_count",
            "max_zip_entry_count",
        ));
    }
    Ok(())
}

fn entry_too_large(member: &Member) -> IntakeError {
    IntakeError::quarantine_rule(
        QuarantineReason::SizeLimitExceeded,
        format!("ZIP entry uncompressed size exceeds limit: {}", member.path),
        "max_zip_entry_uncompressed_bytes",
    )
}

/// Entry count claimed by the end-of-central-directory records (0 when absent).
fn declared_entry_count(bytes: &[u8]) -> u64 {
    const EOCD: &[u8] = b"PK\x05\x06";
    const EOCD64: &[u8] = b"PK\x06\x06";
    const EOCD_SIZE: usize = 22;
    let last = |magic: &[u8]| {
        bytes
            .windows(magic.len())
            .rposition(|window| window == magic)
    };
    let Some(count) = last(EOCD)
        .filter(|at| at + EOCD_SIZE <= bytes.len())
        .map(|at| u16::from_le_bytes([bytes[at + 10], bytes[at + 11]]))
    else {
        return 0;
    };
    // 0xFFFF defers to the ZIP64 record's 64-bit count.
    if count == u16::MAX {
        if let Some(raw) = last(EOCD64)
            .and_then(|at| bytes.get(at + 32..at + 40))
            .and_then(|raw| raw.try_into().ok())
        {
            return u64::from_le_bytes(raw);
        }
    }
    u64::from(count)
}

fn malformed(detail: String) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::MalformedZip, detail)
}
