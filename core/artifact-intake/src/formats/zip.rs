//! Safe ZIP intake — members are inventoried and hashed in isolation, never executed.

use super::{ParseContext, ParseOutcome, WarningLog};
use crate::detect::{detect_format, extension_of};
use crate::error::{IntakeError, QuarantineReason};
use crate::limits::compression_ratio_exceeded;
use crate::manifest::{IntakeManifest, ManifestBuilder, ManifestChildEntry};
use crate::path_safety::{normalize_relative, path_depth};
use crate::types::{DetectedFormat, ValidationStatus};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read, Write};
use zip::read::{ZipArchive, ZipFile};
use zip::result::ZipError;

const EOCD_MAGIC: &[u8] = b"PK\x05\x06";
const EOCD_LEN: usize = 22;
const ZIP64_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_MAGIC: &[u8] = b"PK\x06\x06";
const ZIP64_EOCD_LEN: usize = 56;
/// Longest member name the manifest schema can hold.
const MAX_NAME_LEN: usize = 4_096;

struct Member {
    raw_name: String,
    normalized: String,
    declared: u64,
    compressed: u64,
    method: String,
    is_dir: bool,
}

/// Inspect a ZIP archive without executing members.
///
/// Members are expanded one at a time into the job's scratch directory under generated
/// names, hashed, and removed. They are not stored as separate evidence.
///
/// # Errors
/// Returns quarantine errors for bombs, traversal, encryption, etc.
pub fn parse_zip(
    bytes: &[u8],
    manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
    allow_encrypted: bool,
) -> Result<ParseOutcome, IntakeError> {
    let limits = ctx.limits;
    if bytes.len() as u64 > limits.max_zip_archive_size_bytes {
        return Err(limit(
            QuarantineReason::SizeLimitExceeded,
            "max_zip_archive_size_bytes",
        ));
    }
    // Checked before the central directory is loaded into memory.
    check_entry_count(declared_entry_count(bytes)?, limits.max_zip_entry_count)?;
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| malformed("ZIP central directory could not be read"))?;
    let entry_count = archive.len();
    check_entry_count(entry_count, limits.max_zip_entry_count)?;

    let mut warnings = WarningLog::default();
    let mut builder = ManifestBuilder::new(manifest, limits.max_manifest_entry_count);
    let mut seen = BTreeSet::new();
    let mut total_declared = 0_u64;
    let mut total_measured = 0_u64;
    let mut encrypted = 0_u64;

    for index in 0..entry_count {
        ctx.guard.check_time()?;
        let member = {
            let file = archive
                .by_index_raw(index)
                .map_err(|_| malformed(format!("ZIP entry {index} could not be read")))?;
            inspect(&file, index, ctx, &mut warnings)?
        };
        if !seen.insert(member.normalized.clone()) {
            return Err(IntakeError::quarantine(
                QuarantineReason::SuspiciousStructure,
                format!("duplicate normalized ZIP path: {}", member.normalized),
            ));
        }
        total_declared = total_declared
            .checked_add(member.declared)
            .filter(|total| *total <= limits.max_zip_uncompressed_size_bytes)
            .ok_or_else(|| {
                limit(
                    QuarantineReason::SizeLimitExceeded,
                    "max_zip_uncompressed_size_bytes",
                )
            })?;

        let mut entry = ManifestChildEntry::new(
            member.raw_name.clone(),
            member.normalized.clone(),
            if member.is_dir { "directory" } else { "file" },
        );
        entry.declared_member_size = member.declared;
        entry.compressed_size = Some(member.compressed);
        entry.compression_method = Some(member.method.clone());

        match archive.by_index(index) {
            Ok(mut file) => {
                if !member.is_dir {
                    let budget = limits
                        .max_zip_uncompressed_size_bytes
                        .saturating_sub(total_measured);
                    let expanded = expand(&mut file, &member, budget, ctx)?;
                    total_measured += expanded.size;
                    entry.measured_member_size = expanded.size;
                    entry.member_sha256 = Some(expanded.sha256);
                    if expanded.format == DetectedFormat::Zip {
                        entry
                            .warnings
                            .push("nested archive was not expanded".into());
                    }
                }
                entry.validation_status = if entry.warnings.is_empty() {
                    ValidationStatus::Passed
                } else {
                    ValidationStatus::PassedWithWarnings
                };
            }
            Err(ZipError::UnsupportedArchive(msg)) if msg == ZipError::PASSWORD_REQUIRED => {
                if !allow_encrypted {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::EncryptedArchive,
                        format!("encrypted ZIP entry {index} is not authorized"),
                    ));
                }
                encrypted += 1;
                entry.validation_status = ValidationStatus::Pending;
                entry
                    .warnings
                    .push("encrypted entry was not decrypted, measured, or hashed".into());
            }
            Err(_) => {
                return Err(malformed(format!(
                    "ZIP entry {index} is damaged or uses an unsupported method"
                )))
            }
        }
        if !entry.warnings.is_empty() {
            warnings.push(format!(
                "{}: {}",
                entry.normalized_member_path, entry.warnings[0]
            ));
        }
        ctx.guard.charge_memory(entry.cost())?;
        builder.push_child(entry)?;
    }

    let mut manifest = builder.finish();
    let meta = &mut manifest.format_metadata;
    meta.insert("entry_count".into(), json!(entry_count));
    meta.insert("encrypted_entry_count".into(), json!(encrypted));
    meta.insert("total_declared_bytes".into(), json!(total_declared));
    meta.insert("total_measured_bytes".into(), json!(total_measured));
    meta.insert("members_stored_separately".into(), json!(false));
    Ok(ParseOutcome {
        manifest,
        records: Vec::new(),
        warnings: warnings.finish(),
    })
}

/// Entry count the `zip` crate will load, found exactly where that crate looks for it.
///
/// Its ZIP64 record overrides the classic one, and is located from the end of the file by the
/// stated comment length. Reading any other field would let a file hide its real count.
fn declared_entry_count(bytes: &[u8]) -> Result<usize, IntakeError> {
    let search_from = bytes.len().saturating_sub(EOCD_LEN + usize::from(u16::MAX));
    let tail = &bytes[search_from..];
    let eocd_at = tail
        .windows(EOCD_LEN)
        .rposition(|window| window.starts_with(EOCD_MAGIC))
        .map(|at| search_from + at)
        .ok_or_else(|| malformed("ZIP end-of-central-directory record is missing"))?;
    let u16_at = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let locator = bytes
        .len()
        .checked_sub(ZIP64_LOCATOR_LEN + EOCD_LEN + u16_at(eocd_at + 20))
        .map(|at| &bytes[at..at + ZIP64_LOCATOR_LEN])
        .filter(|locator| locator.starts_with(ZIP64_LOCATOR_MAGIC));
    let Some(locator) = locator else {
        return Ok(u16_at(eocd_at + 8));
    };
    // Data placed before the archive shifts the record past the offset given for it.
    usize::try_from(u64_at(locator, 8))
        .ok()
        .and_then(|from| bytes.get(from..eocd_at))
        .and_then(|rest| {
            rest.windows(ZIP64_EOCD_LEN)
                .find(|window| window.starts_with(ZIP64_EOCD_MAGIC))
        })
        .map(|record| usize::try_from(u64_at(record, 32)).unwrap_or(usize::MAX))
        .ok_or_else(|| malformed("ZIP64 end-of-central-directory record is missing"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(raw)
}

fn check_entry_count(count: usize, max: u32) -> Result<(), IntakeError> {
    if count > max as usize {
        return Err(limit(
            QuarantineReason::EntryLimitExceeded,
            "max_zip_entry_count",
        ));
    }
    Ok(())
}

/// Check everything the central directory says about a member before expanding it.
fn inspect(
    file: &ZipFile<'_>,
    index: usize,
    ctx: &ParseContext<'_>,
    warnings: &mut WarningLog,
) -> Result<Member, IntakeError> {
    let raw_name = file.name().to_string();
    if std::str::from_utf8(file.name_raw()).is_err() {
        if raw_name.contains(char::REPLACEMENT_CHARACTER) {
            return Err(IntakeError::quarantine(
                QuarantineReason::InvalidEncoding,
                format!("ZIP entry {index} has an invalid UTF-8 filename"),
            ));
        }
        warnings.push(format!("ZIP entry {index} filename decoded as CP437"));
    }
    if raw_name.len() > MAX_NAME_LEN {
        return Err(IntakeError::quarantine(
            QuarantineReason::SuspiciousStructure,
            format!("ZIP entry {index} has an overlong name"),
        ));
    }
    match file.unix_mode().unwrap_or(0) & 0o170_000 {
        0o120_000 => {
            return Err(IntakeError::quarantine(
                QuarantineReason::UnsafeSymlink,
                format!("ZIP entry {index} is a symlink"),
            ))
        }
        0o020_000 | 0o060_000 | 0o010_000 | 0o140_000 => {
            return Err(IntakeError::quarantine(
                QuarantineReason::SpecialFile,
                format!("ZIP entry {index} is a device or special file"),
            ))
        }
        _ => {}
    }
    let normalized = normalize_relative(&raw_name)?;
    if path_depth(&normalized) > ctx.limits.max_zip_path_depth {
        return Err(limit(
            QuarantineReason::RecursionLimitExceeded,
            "max_zip_path_depth",
        ));
    }
    let declared = file.size();
    let compressed = file.compressed_size();
    match compression_ratio_exceeded(declared, compressed, ctx.limits.max_zip_compression_ratio) {
        Some(true) => {
            return Err(limit(
                QuarantineReason::CompressionBomb,
                "max_zip_compression_ratio",
            ))
        }
        // No ratio exists without compressed bytes; only a truly empty entry is acceptable.
        None if declared > 0 => {
            return Err(IntakeError::quarantine(
                QuarantineReason::CompressionBomb,
                format!("ZIP entry {index} declares data but has no compressed bytes"),
            ))
        }
        Some(false) | None => {}
    }
    if declared > ctx.limits.max_zip_entry_uncompressed_bytes {
        return Err(limit(
            QuarantineReason::SizeLimitExceeded,
            "max_zip_entry_uncompressed_bytes",
        ));
    }
    Ok(Member {
        is_dir: raw_name.ends_with(['/', '\\']),
        method: file.compression().to_string(),
        raw_name,
        normalized,
        declared,
        compressed,
    })
}

struct Expanded {
    size: u64,
    sha256: String,
    format: DetectedFormat,
}

fn expand(
    file: &mut ZipFile<'_>,
    member: &Member,
    total_budget: u64,
    ctx: &ParseContext<'_>,
) -> Result<Expanded, IntakeError> {
    let io = |err: std::io::Error| IntakeError::Persistence(format!("ZIP scratch file: {err}"));
    let path = ctx.temp_root.join("member.part");
    let mut out = fs::File::create(&path).map_err(io)?;
    let mut hasher = Sha256::new();
    let mut head = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut size = 0_u64;
    loop {
        ctx.guard.check_time()?;
        let read = file
            .read(&mut buffer)
            .map_err(|_| malformed("ZIP member data is damaged"))?;
        if read == 0 {
            break;
        }
        let part = &buffer[..read];
        size += read as u64;
        // The declared size was already checked, so expanding past it means it was false.
        if size > member.declared || size > total_budget {
            return Err(IntakeError::quarantine(
                QuarantineReason::CompressionBomb,
                "ZIP member expands beyond its declared size",
            ));
        }
        ctx.guard.charge_temp(read as u64)?;
        hasher.update(part);
        out.write_all(part).map_err(io)?;
        if head.len() < 4_096 {
            head.extend_from_slice(&part[..read.min(4_096)]);
        }
    }
    drop(out);
    fs::remove_file(&path).map_err(io)?;
    ctx.guard.release_temp(size);
    if size != member.declared {
        return Err(IntakeError::quarantine(
            QuarantineReason::SuspiciousStructure,
            "ZIP member is shorter than its declared size",
        ));
    }
    Ok(Expanded {
        size,
        sha256: hex::encode(hasher.finalize()),
        format: detect_format(&head, extension_of(&member.normalized)),
    })
}

fn malformed(detail: impl Into<String>) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::MalformedZip, detail)
}

fn limit(reason: QuarantineReason, rule: &str) -> IntakeError {
    IntakeError::quarantine_rule(reason, format!("ZIP exceeds {rule}"), rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL: u64 = 1_000_000;

    fn zip64_end(offset: u64) -> Vec<u8> {
        let mut out = ZIP64_EOCD_MAGIC.to_vec();
        out.resize(32, 0);
        out.extend(REAL.to_le_bytes());
        out.resize(ZIP64_EOCD_LEN, 0);
        out.extend(ZIP64_LOCATOR_MAGIC);
        out.extend([0; 4]);
        out.extend(offset.to_le_bytes());
        out.extend([1, 0, 0, 0]);
        out
    }

    fn classic_end(on_this_disk: u16, total: u16) -> Vec<u8> {
        let mut out = EOCD_MAGIC.to_vec();
        out.extend([0; 4]);
        out.extend(on_this_disk.to_le_bytes());
        out.extend(total.to_le_bytes());
        out.resize(EOCD_LEN, 0);
        out
    }

    #[test]
    fn classic_count_is_the_one_the_reader_uses() {
        assert_eq!(declared_entry_count(&classic_end(7, 1)).unwrap(), 7);
    }

    #[test]
    fn zip64_count_overrides_the_classic_count() {
        let real = usize::try_from(REAL).unwrap();
        let end = [zip64_end(0), classic_end(1, 1)].concat();
        assert_eq!(declared_entry_count(&end).unwrap(), real);

        let shifted = [vec![0; 100], end].concat();
        assert_eq!(declared_entry_count(&shifted).unwrap(), real);
    }

    #[test]
    fn zip64_locator_in_trailing_bytes_is_not_missed() {
        // The reader finds the locator 42 bytes before the end of the file, not before the
        // classic record.
        let mut end = zip64_end(0);
        let locator = end.split_off(ZIP64_EOCD_LEN);
        let file = [end, vec![0; 4], classic_end(1, 1), locator, vec![0; 22]].concat();
        assert_eq!(
            declared_entry_count(&file).unwrap(),
            usize::try_from(REAL).unwrap()
        );
    }

    #[test]
    fn zip64_locator_without_its_record_is_malformed() {
        let end = [zip64_end(u64::MAX), classic_end(1, 1)].concat();
        assert_eq!(
            declared_entry_count(&end).unwrap_err().quarantine_reason(),
            Some(QuarantineReason::MalformedZip)
        );
    }
}
