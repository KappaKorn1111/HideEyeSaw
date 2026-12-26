//! Safe EVTX intake — binary parse only; never execute event strings or references.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use serde_json::{json, Map, Value};

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
/// Minimum EVTX file header size (common layout).
const FILE_HEADER_MIN: usize = 128;
/// Chunk magic.
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";

/// Parse EVTX structure safely with record/size limits.
///
/// Unsupported or unavailable fields are recorded explicitly. Event-log strings are
/// never interpreted as executable commands; no processes are launched.
///
/// # Errors
/// Returns quarantine errors for corrupted or unsupported EVTX structures.
pub fn parse_evtx(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    if bytes.len() as u64 > ctx.limits.max_file_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "EVTX exceeds max_file_size_bytes",
            "max_file_size_bytes",
        ));
    }
    if bytes.len() < FILE_HEADER_MIN {
        return Err(IntakeError::quarantine(
            QuarantineReason::MalformedEvtx,
            "truncated EVTX header",
        ));
    }
    if !bytes.starts_with(EVTX_MAGIC) {
        return Err(IntakeError::quarantine(
            QuarantineReason::MalformedEvtx,
            "missing ElfFile magic",
        ));
    }

    let first_chunk_number = read_u64_le(bytes, 40)?;
    let last_chunk_number = read_u64_le(bytes, 48)?;
    let header_size = read_u32_le(bytes, 16)? as usize;
    let minor = read_u16_le(bytes, 24)?;
    let major = read_u16_le(bytes, 26)?;

    if header_size < FILE_HEADER_MIN || header_size > bytes.len() {
        return Err(IntakeError::quarantine(
            QuarantineReason::MalformedEvtx,
            "invalid EVTX header size",
        ));
    }
    // Supported versions: commonly 3.1 / 3.2. Record unsupported explicitly.
    if major != 3 || !(1..=2).contains(&minor) {
        warnings.push(format!(
            "unsupported or uncommon EVTX version {major}.{minor}; fields may be incomplete"
        ));
        if major > 3 {
            return Err(IntakeError::quarantine(
                QuarantineReason::MalformedEvtx,
                format!("unsupported EVTX version {major}.{minor}"),
            ));
        }
    }

    let mut records: Vec<Map<String, Value>> = Vec::new();
    let mut record_count = 0_u32;
    let mut offset = header_size;
    let mut chunks_seen = 0_u32;

    while offset + 512 <= bytes.len() {
        if !bytes[offset..].starts_with(CHUNK_MAGIC) {
            // Allow trailing slack / padding without treating as hard corruption when
            // we already saw expected chunks; otherwise fail.
            if chunks_seen == 0 {
                return Err(IntakeError::quarantine(
                    QuarantineReason::MalformedEvtx,
                    format!("expected ElfChnk magic at offset {offset}"),
                ));
            }
            warnings.push(format!(
                "stopped chunk scan at offset {offset}; non-chunk data remaining"
            ));
            break;
        }
        chunks_seen = chunks_seen.saturating_add(1);
        let chunk = &bytes[offset..];
        // Chunk size is typically 65536.
        let chunk_size = 65_536_usize;
        if chunk.len() < chunk_size && chunk.len() < 512 {
            return Err(IntakeError::quarantine(
                QuarantineReason::MalformedEvtx,
                "truncated EVTX chunk",
            ));
        }
        let usable = chunk.len().min(chunk_size);
        let last_event_offset = read_u32_le(chunk, 20)? as usize;
        let mut rec_off = 512_usize;
        while rec_off + 24 <= usable && rec_off <= last_event_offset.saturating_add(24) {
            // Record magic *\x00\x00
            if chunk[rec_off] != b'*' || chunk[rec_off + 1] != 0 || chunk[rec_off + 2] != 0 {
                break;
            }
            let rec_size = read_u32_le(chunk, rec_off + 4)? as usize;
            if rec_size < 28 || rec_off + rec_size > usable {
                return Err(IntakeError::quarantine(
                    QuarantineReason::MalformedEvtx,
                    format!("invalid EVTX record length at chunk offset {rec_off}"),
                ));
            }
            record_count = record_count.saturating_add(1);
            if record_count > ctx.limits.max_evtx_record_count {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::EntryLimitExceeded,
                    "EVTX record count exceeds max_evtx_record_count",
                    "max_evtx_record_count",
                ));
            }

            let record_id = read_u64_le(chunk, rec_off + 8)?;
            let timestamp_raw = read_u64_le(chunk, rec_off + 16)?;
            let timestamp = filetime_to_rfc3339(timestamp_raw, &mut warnings);

            let mut rec = Map::new();
            rec.insert("record_id".into(), json!(record_id));
            let ts_status = if timestamp.is_some() {
                "parsed"
            } else {
                "invalid_or_unavailable"
            };
            rec.insert(
                "timestamp".into(),
                timestamp.map_or(Value::Null, Value::String),
            );
            rec.insert(
                "timestamp_status".into(),
                Value::String(ts_status.to_string()),
            );
            // BinXml payload — do not execute; mark fields not fully preserved.
            rec.insert("channel".into(), Value::Null);
            rec.insert("provider".into(), Value::Null);
            rec.insert("event_id".into(), Value::Null);
            rec.insert("level".into(), Value::Null);
            rec.insert(
                "field_preservation".into(),
                Value::String(
                    "partial: record_id/timestamp extracted; channel/provider/event_id/level unavailable without full BinXml decode"
                        .into(),
                ),
            );
            rec.insert("raw_source_offset".into(), json!((offset + rec_off) as u64));
            rec.insert("raw_source_length".into(), json!(rec_size as u64));
            // Explicitly mark unsupported fields.
            rec.insert(
                "unsupported_fields".into(),
                json!(["channel", "provider", "event_id", "level", "binxml_body"]),
            );

            if (records.len() as u32) < ctx.limits.max_manifest_entry_count.min(256) {
                records.push(rec);
            }
            rec_off += rec_size;
        }
        offset = offset.saturating_add(chunk_size);
    }

    if first_chunk_number > last_chunk_number && chunks_seen > 0 {
        warnings.push(format!(
            "unexpected channel metadata: first_chunk={first_chunk_number} last_chunk={last_chunk_number}"
        ));
    }

    manifest
        .format_metadata
        .insert("evtx_major".into(), json!(major));
    manifest
        .format_metadata
        .insert("evtx_minor".into(), json!(minor));
    manifest
        .format_metadata
        .insert("record_count".into(), json!(record_count));
    manifest
        .format_metadata
        .insert("chunks_seen".into(), json!(chunks_seen));
    manifest
        .format_metadata
        .insert("complete_field_preservation".into(), Value::Bool(false));
    manifest
        .format_metadata
        .insert("event_strings_executed".into(), Value::Bool(false));
    manifest
        .format_metadata
        .insert("processes_launched".into(), Value::Bool(false));
    manifest.validation_status = if warnings.is_empty() {
        ValidationStatus::Passed
    } else {
        ValidationStatus::PassedWithWarnings
    };
    manifest.warnings.append(&mut warnings.clone());
    Ok(ParseOutcome {
        manifest,
        records,
        warnings,
    })
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, IntakeError> {
    let slice = bytes.get(off..off + 2).ok_or_else(|| {
        IntakeError::quarantine(QuarantineReason::MalformedEvtx, "truncated u16 field")
    })?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, IntakeError> {
    let slice = bytes.get(off..off + 4).ok_or_else(|| {
        IntakeError::quarantine(QuarantineReason::MalformedEvtx, "truncated u32 field")
    })?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, IntakeError> {
    let slice = bytes.get(off..off + 8).ok_or_else(|| {
        IntakeError::quarantine(QuarantineReason::MalformedEvtx, "truncated u64 field")
    })?;
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(slice);
    Ok(u64::from_le_bytes(buf))
}

fn filetime_to_rfc3339(filetime: u64, warnings: &mut Vec<String>) -> Option<String> {
    // Windows FILETIME: 100-ns intervals since 1601-01-01.
    // Convert to Unix by subtracting 11644473600 seconds.
    const EPOCH_DIFF_SECONDS: u64 = 11_644_473_600;
    let seconds = filetime / 10_000_000;
    if seconds < EPOCH_DIFF_SECONDS {
        warnings.push(format!("invalid EVTX timestamp FILETIME={filetime}"));
        return None;
    }
    let unix = seconds - EPOCH_DIFF_SECONDS;
    let secs = i64::try_from(unix).ok()?;
    chrono::DateTime::from_timestamp(secs, 0).map(|dt| dt.to_rfc3339())
}
