//! Safe EVTX intake — binary parse only; never execute event strings or references.

use super::binxml::{decode_system, SystemFields};
use super::{check_file_size, ParseContext, ParseOutcome, RecordLog, WarningLog};
use crate::error::{IntakeError, QuarantineReason};
use crate::manifest::IntakeManifest;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";
const RECORD_MAGIC: &[u8] = &[0x2a, 0x2a, 0, 0];
const FILE_HEADER_LEN: usize = 128;
const HEADER_BLOCK_LEN: usize = 4_096;
const CHUNK_LEN: usize = 65_536;
const CHUNK_HEADER_LEN: usize = 512;
/// Record header (24 bytes) plus the trailing copy of the size.
const RECORD_MIN_LEN: usize = 28;
const FILE_DIRTY: u32 = 1;
const CHUNK_NO_CRC: u32 = 4;
/// Year 10000 as a FILETIME; later values do not fit an RFC 3339 timestamp.
const FILETIME_MAX: u64 = 2_650_467_744_000_000_000;

/// Parse EVTX structure safely with record/size limits.
///
/// Framing and checksum damage is rejected. A record whose binary XML cannot be decoded is
/// kept with its unavailable fields listed. Event strings are never interpreted.
///
/// # Errors
/// Returns quarantine errors for corrupted or unsupported EVTX structures.
pub fn parse_evtx(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    check_file_size(bytes, ctx.limits)?;
    let mut warnings = WarningLog::default();
    if bytes.len() < HEADER_BLOCK_LEN {
        return Err(malformed("truncated EVTX header"));
    }
    if !bytes.starts_with(EVTX_MAGIC) {
        return Err(malformed("missing ElfFile magic"));
    }
    let minor = u16_at(bytes, 36);
    let major = u16_at(bytes, 38);
    if major != 3 || minor > 2 {
        return Err(malformed(format!(
            "unsupported EVTX version {major}.{minor}"
        )));
    }
    if u32_at(bytes, 32) as usize != FILE_HEADER_LEN
        || usize::from(u16_at(bytes, 40)) != HEADER_BLOCK_LEN
    {
        return Err(malformed("invalid EVTX header size"));
    }
    let dirty = u32_at(bytes, 120) & FILE_DIRTY != 0;
    if crc32fast::hash(&bytes[..120]) != u32_at(bytes, 124) {
        damaged(dirty, "EVTX file header checksum mismatch", &mut warnings)?;
    }
    if dirty {
        warnings.push("EVTX file is flagged dirty; header counts may be stale");
    }

    let declared_chunks = usize::from(u16_at(bytes, 42));
    let body = &bytes[HEADER_BLOCK_LEN..];
    if body.len() / CHUNK_LEN < declared_chunks {
        damaged(
            dirty,
            "EVTX file is shorter than its chunk count",
            &mut warnings,
        )?;
    }
    if body.len() % CHUNK_LEN != 0 {
        warnings.push("trailing bytes after the last whole EVTX chunk were not parsed");
    }

    let mut state = Records {
        ctx: *ctx,
        log: RecordLog::new(*ctx),
        count: 0,
        undecoded: 0,
        renumbered: 0,
        channels: BTreeSet::new(),
    };
    let mut parsed_chunks = 0_u64;
    let mut empty_chunks = 0_u64;
    for (index, chunk) in body.chunks_exact(CHUNK_LEN).enumerate() {
        if chunk.starts_with(CHUNK_MAGIC) {
            let offset = HEADER_BLOCK_LEN + index * CHUNK_LEN;
            parse_chunk(chunk, offset, dirty, &mut state, &mut warnings)?;
            parsed_chunks += 1;
        } else if index < declared_chunks {
            return Err(malformed(format!("chunk {index} has no ElfChnk magic")));
        } else if chunk[..8].iter().all(|b| *b == 0) {
            empty_chunks += 1;
        } else {
            warnings.push(format!(
                "unrecognized data in chunk slot {index} was not parsed"
            ));
        }
    }
    if state.channels.len() > 1 {
        warnings.push(format!(
            "unexpected channel metadata: {} different channels in one file",
            state.channels.len()
        ));
    }
    if state.undecoded > 0 {
        warnings.push(format!(
            "{} records kept without decoded System fields",
            state.undecoded
        ));
    }
    if state.renumbered > 0 {
        // Exporting a log renumbers its records, so this is recorded rather than rejected.
        warnings.push(format!(
            "{} records have an EventRecordID that differs from their number in the file",
            state.renumbered
        ));
    }

    let meta = &mut manifest.format_metadata;
    meta.insert("evtx_version".into(), json!(format!("{major}.{minor}")));
    meta.insert("record_count".into(), json!(state.count));
    meta.insert("undecoded_record_count".into(), json!(state.undecoded));
    meta.insert("chunk_count".into(), json!(parsed_chunks));
    meta.insert("empty_chunk_count".into(), json!(empty_chunks));
    meta.insert("complete_field_preservation".into(), Value::Bool(false));
    let records = state.log.finish(&mut warnings);
    Ok(ParseOutcome {
        manifest,
        records,
        warnings: warnings.finish(),
    })
}

struct Records<'a> {
    ctx: ParseContext<'a>,
    log: RecordLog<'a>,
    count: u32,
    undecoded: u32,
    renumbered: u32,
    channels: BTreeSet<String>,
}

fn parse_chunk(
    chunk: &[u8],
    chunk_offset: usize,
    dirty: bool,
    state: &mut Records<'_>,
    warnings: &mut WarningLog,
) -> Result<(), IntakeError> {
    let free_space = u32_at(chunk, 48) as usize;
    if !(CHUNK_HEADER_LEN..=CHUNK_LEN).contains(&free_space) {
        return Err(malformed(format!(
            "chunk at offset {chunk_offset} has an invalid free-space offset"
        )));
    }
    if u32_at(chunk, 120) & CHUNK_NO_CRC == 0 {
        let mut header = crc32fast::Hasher::new();
        header.update(&chunk[..120]);
        header.update(&chunk[128..CHUNK_HEADER_LEN]);
        if header.finalize() != u32_at(chunk, 124)
            || crc32fast::hash(&chunk[CHUNK_HEADER_LEN..free_space]) != u32_at(chunk, 52)
        {
            damaged(
                dirty,
                &format!("checksum mismatch in chunk at offset {chunk_offset}"),
                warnings,
            )?;
        }
    }

    let mut at = CHUNK_HEADER_LEN;
    while at < free_space {
        state.ctx.guard.check_time()?;
        let record = &chunk[at..free_space];
        if record.len() < RECORD_MIN_LEN || !record.starts_with(RECORD_MAGIC) {
            return Err(malformed(format!(
                "corrupted EVTX record at offset {}",
                chunk_offset + at
            )));
        }
        let size = u32_at(record, 4) as usize;
        if !(RECORD_MIN_LEN..=record.len()).contains(&size)
            || u32_at(record, size - 4) as usize != size
        {
            return Err(malformed(format!(
                "invalid EVTX record length at offset {}",
                chunk_offset + at
            )));
        }
        state.count += 1;
        if state.count > state.ctx.limits.max_evtx_record_count {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                "EVTX record count exceeds max_evtx_record_count",
                "max_evtx_record_count",
            ));
        }
        let decoded = decode_system(chunk, at + 24, at + size - 4);
        push_record(state, warnings, record, chunk_offset + at, size, decoded)?;
        at += size;
    }
    Ok(())
}

fn push_record(
    state: &mut Records<'_>,
    warnings: &mut WarningLog,
    raw: &[u8],
    offset: usize,
    size: usize,
    decoded: Result<SystemFields, &'static str>,
) -> Result<(), IntakeError> {
    let number_in_file = u64_at(raw, 8);
    let timestamp = filetime_to_rfc3339(u64_at(raw, 16));
    if timestamp.is_none() {
        warnings.push(format!("record {number_in_file} has an invalid timestamp"));
    }
    let (fields, decode_error) = match decoded {
        Ok(fields) => (fields, None),
        Err(err) => {
            state.undecoded += 1;
            warnings.push(format!("record {number_in_file}: {err}"));
            (SystemFields::default(), Some(err))
        }
    };
    if fields
        .record_id
        .as_ref()
        .is_some_and(|id| *id != number_in_file.to_string())
    {
        state.renumbered += 1;
    }
    if let Some(channel) = &fields.channel {
        // Two are enough to prove a mismatch; the set must not grow with hostile input.
        if state.channels.len() < 2 {
            state.channels.insert(channel.clone());
        }
    }

    let mut record = Map::new();
    let mut unavailable = Vec::new();
    let mut cost = 512;
    let number = |text: String| text.parse::<u64>().map_or(Value::String(text), Value::from);
    for (name, value) in [
        ("timestamp", timestamp.map(Value::String)),
        ("channel", fields.channel.map(Value::String)),
        ("provider", fields.provider.map(Value::String)),
        ("event_id", fields.event_id.map(number)),
        ("level", fields.level.map(number)),
        ("record_id", fields.record_id.map(number)),
    ] {
        if value.is_none() {
            unavailable.push(name);
        }
        cost += value.as_ref().and_then(Value::as_str).map_or(0, str::len);
        record.insert(name.into(), value.unwrap_or(Value::Null));
    }
    record.insert("record_number_in_file".into(), json!(number_in_file));
    record.insert("raw_source_offset".into(), json!(offset));
    record.insert("raw_source_length".into(), json!(size));
    record.insert("unavailable_fields".into(), json!(unavailable));
    record.insert(
        "not_normalized".into(),
        json!(["other System fields", "EventData", "UserData"]),
    );
    if let Some(err) = decode_error {
        record.insert("decode_error".into(), json!(err));
    }
    state.log.push(record, cost)
}

fn malformed(detail: impl Into<String>) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::MalformedEvtx, detail)
}

/// A dirty log was not closed cleanly, so stale headers are expected and only warned about.
fn damaged(dirty: bool, detail: &str, warnings: &mut WarningLog) -> Result<(), IntakeError> {
    if dirty {
        warnings.push(detail);
        Ok(())
    } else {
        Err(malformed(detail))
    }
}

// Callers check the enclosing header or record length first.
fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from(u32_at(bytes, at)) | u64::from(u32_at(bytes, at + 4)) << 32
}

/// Convert a FILETIME (100 ns ticks since 1601); zero and out-of-range values are invalid.
fn filetime_to_rfc3339(filetime: u64) -> Option<String> {
    const EPOCH_DIFF_SECONDS: i64 = 11_644_473_600;
    if filetime == 0 || filetime >= FILETIME_MAX {
        return None;
    }
    let seconds = i64::try_from(filetime / 10_000_000).ok()? - EPOCH_DIFF_SECONDS;
    let nanos = u32::try_from(filetime % 10_000_000).ok()? * 100;
    chrono::DateTime::from_timestamp(seconds, nanos)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}
