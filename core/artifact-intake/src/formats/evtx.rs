//! Safe EVTX intake — binary parse only; never execute event strings or references.
//!
//! Layout (all integers little-endian):
//! - File header: magic, first/last chunk numbers at 0x08/0x10, header size 0x20,
//!   version 0x24/0x26, first-chunk offset 0x28, flags 0x78, CRC32 0x7C.
//! - Chunk (64 KiB): magic, free-space offset 0x30, records CRC32 0x34,
//!   header CRC32 0x7C; records fill 512..free-space offset without gaps.
//! - Record: `**\0\0`, size, record id, FILETIME, BinXml, repeated size.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::binxml::{decode_system, SystemFields};
use crate::formats::{note_projection, ParseContext, ParseOutcome, MAX_PROJECTED_RECORDS};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use serde_json::{json, Map, Value};

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";
const RECORD_MAGIC: &[u8] = b"**\0\0";
const FILE_HEADER_SIZE: usize = 128;
const CHUNK_SIZE: usize = 65_536;
const RECORDS_START: usize = 512;
/// Magic, size, record id, FILETIME, and the trailing size copy.
const RECORD_OVERHEAD: usize = 28;
const FLAG_DIRTY: u32 = 0x1;
const FLAG_NO_CRC32: u32 = 0x4;
/// Conservative allowance for one retained record map.
const PROJECTED_RECORD_BYTES: u64 = 4_096;

#[derive(Default)]
struct Totals {
    records: u32,
    chunks: u32,
    unallocated_chunks: u32,
    checksum_failures: u32,
    undecoded_records: u32,
    record_id_mismatches: u32,
    invalid_timestamps: u32,
}

/// Parse EVTX structure safely with record, size, memory, and time limits.
///
/// Fields that are absent, could not be decoded, or come from a chunk whose
/// checksum does not match are labelled as such on every record.
///
/// # Errors
/// Returns quarantine errors for corrupted or unsupported EVTX structures.
pub fn parse_evtx(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    ctx.check_timeout()?;
    if bytes.len() < FILE_HEADER_SIZE {
        return Err(malformed("truncated EVTX header"));
    }
    if !bytes.starts_with(EVTX_MAGIC) {
        return Err(malformed("missing ElfFile magic"));
    }
    if u32_at(bytes, 0x20)? as usize != FILE_HEADER_SIZE {
        return Err(malformed("invalid EVTX header size"));
    }
    let minor = u16_at(bytes, 0x24)?;
    let major = u16_at(bytes, 0x26)?;
    if major != 3 {
        return Err(malformed(format!(
            "unsupported EVTX version {major}.{minor}"
        )));
    }
    let first_chunk = u16_at(bytes, 0x28)? as usize;
    if first_chunk < FILE_HEADER_SIZE || first_chunk > bytes.len() {
        return Err(malformed("invalid EVTX header block size"));
    }

    let mut warnings = Vec::new();
    if !(1..=2).contains(&minor) {
        warnings.push(format!("unrecognized EVTX minor version {major}.{minor}"));
    }
    if u64_at(bytes, 0x08)? > u64_at(bytes, 0x10)? {
        warnings.push("EVTX header lists its first chunk after its last chunk".into());
    }
    let flags = u32_at(bytes, 0x78)?;
    let has_checksums = flags & FLAG_NO_CRC32 == 0;
    if flags & FLAG_DIRTY != 0 {
        warnings.push("EVTX log was not closed cleanly; recent records may be missing".into());
    }
    if has_checksums && crc32fast::hash(&bytes[..0x78]) != u32_at(bytes, 0x7c)? {
        warnings.push("EVTX file header checksum mismatch".into());
    }

    let mut totals = Totals::default();
    let mut records = Vec::new();
    let chunks = bytes[first_chunk..].chunks_exact(CHUNK_SIZE);
    if !chunks.remainder().is_empty() {
        return Err(malformed("truncated EVTX chunk"));
    }
    for (index, chunk) in chunks.enumerate() {
        ctx.check_timeout()?;
        // Windows preallocates log space, leaving zeroed chunks at the end.
        if chunk.iter().all(|&byte| byte == 0) {
            totals.unallocated_chunks += 1;
            continue;
        }
        let base = first_chunk + index * CHUNK_SIZE;
        if !chunk.starts_with(CHUNK_MAGIC) {
            return Err(malformed(format!(
                "expected ElfChnk magic at offset {base}"
            )));
        }
        totals.chunks += 1;
        parse_chunk(chunk, base, has_checksums, ctx, &mut totals, &mut records)?;
    }

    for (count, what) in [
        (
            totals.checksum_failures,
            "chunk(s) failed checksum verification; their fields are marked unverified",
        ),
        (
            totals.undecoded_records,
            "record(s) contain System BinXml that could not be fully decoded",
        ),
        (
            totals.record_id_mismatches,
            "record(s) disagree with their own EventRecordID",
        ),
        (
            totals.invalid_timestamps,
            "record(s) have an unrepresentable timestamp",
        ),
    ] {
        if count > 0 {
            warnings.push(format!("{count} EVTX {what}"));
        }
    }

    note_projection(&mut manifest, records.len(), u64::from(totals.records));
    for (key, value) in [
        ("evtx_major", json!(major)),
        ("evtx_minor", json!(minor)),
        ("record_count", json!(totals.records)),
        ("chunks_seen", json!(totals.chunks)),
        ("unallocated_chunks", json!(totals.unallocated_chunks)),
        ("checksums_present", json!(has_checksums)),
        ("complete_field_preservation", json!(false)),
        ("event_strings_executed", json!(false)),
        ("processes_launched", json!(false)),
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
        records,
        warnings,
    })
}

fn parse_chunk(
    chunk: &[u8],
    base: usize,
    has_checksums: bool,
    ctx: &ParseContext<'_>,
    totals: &mut Totals,
    records: &mut Vec<Map<String, Value>>,
) -> Result<(), IntakeError> {
    let end = u32_at(chunk, 0x30)? as usize;
    if !(RECORDS_START..=CHUNK_SIZE).contains(&end) {
        return Err(malformed(format!(
            "invalid EVTX free-space offset in chunk at {base}"
        )));
    }
    let verified = !has_checksums || {
        let mut header = crc32fast::Hasher::new();
        header.update(&chunk[..0x78]);
        header.update(&chunk[0x80..RECORDS_START]);
        header.finalize() == u32_at(chunk, 0x7c)?
            && crc32fast::hash(&chunk[RECORDS_START..end]) == u32_at(chunk, 0x34)?
    };
    totals.checksum_failures += u32::from(!verified);

    let mut offset = RECORDS_START;
    while offset < end {
        ctx.check_timeout()?;
        let at = base + offset;
        if end - offset < RECORD_OVERHEAD || !chunk[offset..].starts_with(RECORD_MAGIC) {
            return Err(malformed(format!("invalid EVTX record header at {at}")));
        }
        let size = u32_at(chunk, offset + 4)? as usize;
        if size < RECORD_OVERHEAD || size > end - offset {
            return Err(malformed(format!("invalid EVTX record length at {at}")));
        }
        if u32_at(chunk, offset + size - 4)? as usize != size {
            return Err(malformed(format!(
                "EVTX record trailing size mismatch at {at}"
            )));
        }
        totals.records += 1;
        if totals.records > ctx.limits.max_evtx_record_count {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                "EVTX record count exceeds max_evtx_record_count",
                "max_evtx_record_count",
            ));
        }

        let record_id = u64_at(chunk, offset + 8)?;
        let timestamp = filetime_to_rfc3339(u64_at(chunk, offset + 16)?);
        totals.invalid_timestamps += u32::from(timestamp.is_none());
        let mut fields = SystemFields::default();
        let decoded = decode_system(chunk, offset + 24, offset + size - 4, &mut fields);
        totals.undecoded_records += u32::from(decoded.is_err());
        let id_mismatch = fields
            .event_record_id
            .as_ref()
            .is_some_and(|id| id != &json!(record_id));
        totals.record_id_mismatches += u32::from(id_mismatch);

        if records.len() < MAX_PROJECTED_RECORDS {
            ctx.account_memory(PROJECTED_RECORD_BYTES, "evtx_record")?;
            let mut record = Map::new();
            let mut labels = Labels::new(verified, decoded.err());
            labels.insert(&mut record, "record_id", Some(json!(record_id)));
            labels.insert(&mut record, "timestamp", timestamp.map(Value::String));
            labels.insert(&mut record, "channel", fields.channel);
            labels.insert(&mut record, "provider", fields.provider);
            labels.insert(&mut record, "event_id", fields.event_id);
            labels.insert(&mut record, "level", fields.level);
            labels.finish(&mut record);
            record.insert("raw_source_offset".into(), json!(at));
            record.insert("raw_source_length".into(), json!(size));
            records.push(record);
        }
        offset += size;
    }
    Ok(())
}

/// Tracks how each normalized field was obtained.
struct Labels {
    verified: bool,
    decode_error: Option<&'static str>,
    unsupported: Vec<&'static str>,
    unverified: Vec<&'static str>,
}

impl Labels {
    fn new(verified: bool, decode_error: Option<&'static str>) -> Self {
        Self {
            verified,
            decode_error,
            // Event payload is never normalized; it stays in the raw artifact.
            unsupported: vec!["event_data"],
            unverified: Vec::new(),
        }
    }

    fn insert(
        &mut self,
        record: &mut Map<String, Value>,
        name: &'static str,
        value: Option<Value>,
    ) {
        let status = match (&value, self.decode_error) {
            (Some(_), _) if self.verified => "extracted",
            (Some(_), _) => {
                self.unverified.push(name);
                "unverified"
            }
            (None, Some(_)) if name != "timestamp" => {
                self.unsupported.push(name);
                "unsupported"
            }
            (None, _) => "unavailable",
        };
        record.insert(name.into(), value.unwrap_or(Value::Null));
        record.insert(format!("{name}_status"), status.into());
    }

    fn finish(self, record: &mut Map<String, Value>) {
        record.insert("unsupported_fields".into(), json!(self.unsupported));
        record.insert("unverified_fields".into(), json!(self.unverified));
        if let Some(error) = self.decode_error {
            record.insert("decode_error".into(), error.into());
        }
    }
}

fn malformed(detail: impl Into<String>) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::MalformedEvtx, detail)
}

fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], IntakeError> {
    bytes
        .get(offset..offset + N)
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| malformed("truncated EVTX structure"))
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, IntakeError> {
    array_at(bytes, offset).map(u16::from_le_bytes)
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, IntakeError> {
    array_at(bytes, offset).map(u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, IntakeError> {
    array_at(bytes, offset).map(u64::from_le_bytes)
}

/// Convert a FILETIME (100 ns ticks since 1601-01-01) without losing precision.
fn filetime_to_rfc3339(filetime: u64) -> Option<String> {
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;
    let seconds = i64::try_from(filetime / TICKS_PER_SECOND).ok()? - UNIX_EPOCH_SECONDS;
    let nanos = u32::try_from(filetime % TICKS_PER_SECOND).ok()? * 100;
    if filetime == 0 {
        return None;
    }
    let time = chrono::DateTime::from_timestamp(seconds, nanos)?;
    // RFC 3339 has no representation for five-digit years.
    (chrono::Datelike::year(&time) <= 9_999)
        .then(|| time.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
}
