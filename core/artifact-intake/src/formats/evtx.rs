//! Safe EVTX intake — binary parse only; never execute event strings or references.
//!
//! File / chunk / record offsets follow the Microsoft EVTX (libevtx) layout:
//! - File header: first/last chunk at 0x08/0x10, header_size 0x20, versions 0x24/0x26,
//!   header_block_size (first chunk offset) at 0x28.
//! - Chunk: last event record data offset at 0x2C; records begin at chunk+512.
//! - Record magic: `0x00002a2a` (`**\0\0`); size at +4; record id at +8; FILETIME at +16.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use serde_json::{json, Map, Value};

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";
/// Minimum EVTX file header structure size.
const FILE_HEADER_MIN: usize = 128;
/// Record signature bytes for `0x00002a2a`.
const RECORD_MAGIC: [u8; 4] = [b'*', b'*', 0, 0];
const CHUNK_SIZE: usize = 65_536;
const RECORD_DATA_START: usize = 512;

/// Parse EVTX structure safely with record/size/memory/time limits.
///
/// Unsupported or unavailable BinXml fields are recorded explicitly. Event-log
/// strings are never interpreted as executable commands; no processes are launched.
///
/// # Errors
/// Returns quarantine errors for corrupted or unsupported EVTX structures.
pub fn parse_evtx(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    ctx.check_timeout()?;
    ctx.account_memory(bytes.len() as u64, "evtx_input_buffer")?;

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

    // Correct EVTX file-header offsets (libevtx / MS-EVEN).
    let first_chunk_number = read_u64_le(bytes, 0x08)?;
    let last_chunk_number = read_u64_le(bytes, 0x10)?;
    let header_size = read_u32_le(bytes, 0x20)? as usize;
    let minor = read_u16_le(bytes, 0x24)?;
    let major = read_u16_le(bytes, 0x26)?;
    let header_block_size = read_u16_le(bytes, 0x28)? as usize;

    if header_size < FILE_HEADER_MIN || header_size > bytes.len() {
        return Err(IntakeError::quarantine(
            QuarantineReason::MalformedEvtx,
            "invalid EVTX header size",
        ));
    }
    if header_block_size < header_size || header_block_size > bytes.len() {
        return Err(IntakeError::quarantine(
            QuarantineReason::MalformedEvtx,
            "invalid EVTX header block size",
        ));
    }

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
    let mut offset = header_block_size;
    let mut chunks_seen = 0_u32;

    while offset + 512 <= bytes.len() {
        ctx.check_timeout()?;
        if !bytes[offset..].starts_with(CHUNK_MAGIC) {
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
        if chunk.len() < 512 {
            return Err(IntakeError::quarantine(
                QuarantineReason::MalformedEvtx,
                "truncated EVTX chunk",
            ));
        }
        let usable = chunk.len().min(CHUNK_SIZE);
        // Last event record data offset is at chunk + 0x2C.
        let last_event_offset = read_u32_le(chunk, 0x2C)? as usize;
        let mut rec_off = RECORD_DATA_START;
        while rec_off + 24 <= usable && rec_off <= last_event_offset.saturating_add(24) {
            ctx.check_timeout()?;
            if chunk[rec_off..rec_off + 4] != RECORD_MAGIC {
                break;
            }
            let rec_size = read_u32_le(chunk, rec_off + 4)? as usize;
            if rec_size < 28 || rec_off + rec_size > usable {
                return Err(IntakeError::quarantine(
                    QuarantineReason::MalformedEvtx,
                    format!("invalid EVTX record length at chunk offset {rec_off}"),
                ));
            }
            // Trailing size copy must match when present.
            if rec_size >= 4 {
                let trail = read_u32_le(chunk, rec_off + rec_size - 4)? as usize;
                if trail != rec_size {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::MalformedEvtx,
                        format!("EVTX record trailing size mismatch at chunk offset {rec_off}"),
                    ));
                }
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

            let binxml = &chunk[rec_off + 24..rec_off + rec_size - 4];
            let fields = extract_system_fields(binxml, &mut warnings);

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
            insert_field(&mut rec, "channel", &fields.channel);
            insert_field(&mut rec, "provider", &fields.provider);
            insert_field(&mut rec, "event_id", &fields.event_id);
            insert_field(&mut rec, "level", &fields.level);
            rec.insert(
                "field_preservation".into(),
                Value::String(fields.preservation_summary()),
            );
            rec.insert("raw_source_offset".into(), json!((offset + rec_off) as u64));
            rec.insert("raw_source_length".into(), json!(rec_size as u64));
            rec.insert(
                "unsupported_fields".into(),
                json!(fields.unsupported_list()),
            );
            rec.insert("unverified_fields".into(), json!(fields.unverified_list()));

            ctx.account_memory(256, "evtx_record_map")?;
            if (records.len() as u32) < ctx.limits.max_manifest_entry_count.min(256) {
                records.push(rec);
            }
            rec_off += rec_size;
        }
        offset = offset.saturating_add(CHUNK_SIZE);
    }

    if first_chunk_number > last_chunk_number && chunks_seen > 0 {
        warnings.push(format!(
            "unexpected chunk metadata: first_chunk={first_chunk_number} last_chunk={last_chunk_number}"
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
        .insert("header_block_size".into(), json!(header_block_size as u64));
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

#[derive(Debug, Default)]
struct FieldValue {
    value: Option<Value>,
    status: FieldStatus,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum FieldStatus {
    #[default]
    Missing,
    Extracted,
    Unverified,
    Unsupported,
}

#[derive(Debug, Default)]
struct SystemFields {
    channel: FieldValue,
    provider: FieldValue,
    event_id: FieldValue,
    level: FieldValue,
    saw_template: bool,
}

impl SystemFields {
    fn preservation_summary(&self) -> String {
        let mut parts = Vec::new();
        for (name, f) in [
            ("channel", &self.channel),
            ("provider", &self.provider),
            ("event_id", &self.event_id),
            ("level", &self.level),
        ] {
            parts.push(format!("{name}:{}", status_label(f.status)));
        }
        if self.saw_template {
            parts.push("binxml_template:unverified".into());
        }
        format!(
            "partial: record_id/timestamp from record header; {}",
            parts.join(", ")
        )
    }

    fn unsupported_list(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.channel.status == FieldStatus::Unsupported {
            out.push("channel");
        }
        if self.provider.status == FieldStatus::Unsupported {
            out.push("provider");
        }
        if self.event_id.status == FieldStatus::Unsupported {
            out.push("event_id");
        }
        if self.level.status == FieldStatus::Unsupported {
            out.push("level");
        }
        out.push("binxml_body");
        out
    }

    fn unverified_list(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.channel.status == FieldStatus::Unverified {
            out.push("channel");
        }
        if self.provider.status == FieldStatus::Unverified {
            out.push("provider");
        }
        if self.event_id.status == FieldStatus::Unverified {
            out.push("event_id");
        }
        if self.level.status == FieldStatus::Unverified {
            out.push("level");
        }
        if self.saw_template {
            out.push("binxml_template_instance");
        }
        out
    }
}

fn status_label(status: FieldStatus) -> &'static str {
    match status {
        FieldStatus::Missing => "unavailable",
        FieldStatus::Extracted => "extracted",
        FieldStatus::Unverified => "unverified",
        FieldStatus::Unsupported => "unsupported",
    }
}

fn insert_field(rec: &mut Map<String, Value>, name: &str, field: &FieldValue) {
    rec.insert(name.into(), field.value.clone().unwrap_or(Value::Null));
    rec.insert(
        format!("{name}_status"),
        Value::String(status_label(field.status).into()),
    );
}

/// Bounded BinXml walker for System-section scalars. Never executes content.
fn extract_system_fields(binxml: &[u8], warnings: &mut Vec<String>) -> SystemFields {
    let mut fields = SystemFields::default();
    if binxml.is_empty() {
        fields.channel.status = FieldStatus::Missing;
        fields.provider.status = FieldStatus::Missing;
        fields.event_id.status = FieldStatus::Missing;
        fields.level.status = FieldStatus::Missing;
        return fields;
    }

    let mut i = 0_usize;
    let mut name_stack: Vec<String> = Vec::new();
    let mut attr_name: Option<String> = None;
    let mut steps = 0_u32;

    while i < binxml.len() && steps < 100_000 {
        steps = steps.saturating_add(1);
        let token = binxml[i];
        i += 1;
        match token {
            0x00 => break, // EOF
            0x0f => {
                // FragmentHeader: major, minor, flags, (optional)
                if i + 3 > binxml.len() {
                    break;
                }
                i += 3;
            }
            0x01 | 0x41 => {
                // OpenStartElementTag (+ optional 0x40 flag bit already in token)
                if i + 6 > binxml.len() {
                    break;
                }
                // dependency id (u16) then size (u32) then name
                i += 2;
                let _size = match read_u32_le_opt(binxml, i) {
                    Some(v) => v as usize,
                    None => break,
                };
                i += 4;
                match read_binxml_name(binxml, &mut i) {
                    Some(name) => name_stack.push(name),
                    None => break,
                }
            }
            0x02 | 0x03 => {
                // CloseStartElement / CloseEmptyElement
            }
            0x04 => {
                name_stack.pop();
            }
            0x06 | 0x46 => {
                // Attribute
                if i + 2 > binxml.len() {
                    break;
                }
                // Optional dependency skipped when present in high tokens; read name.
                match read_binxml_name(binxml, &mut i) {
                    Some(name) => attr_name = Some(name),
                    None => break,
                }
            }
            0x05 => {
                let Some(vtype) = binxml.get(i).copied() else {
                    break;
                };
                i += 1;
                let Some(value) = decode_binxml_value(vtype, binxml, &mut i) else {
                    warnings.push(format!(
                        "unsupported or unverified BinXml value type 0x{vtype:02x}"
                    ));
                    continue;
                };
                let target = attr_name
                    .take()
                    .or_else(|| name_stack.last().cloned())
                    .unwrap_or_default();
                assign_system_field(&mut fields, &target, value);
            }
            0x0c => {
                // TemplateInstance — do not fully expand; mark unverified.
                fields.saw_template = true;
                if fields.channel.status == FieldStatus::Missing {
                    fields.channel.status = FieldStatus::Unverified;
                }
                if fields.provider.status == FieldStatus::Missing {
                    fields.provider.status = FieldStatus::Unverified;
                }
                if fields.event_id.status == FieldStatus::Missing {
                    fields.event_id.status = FieldStatus::Unverified;
                }
                if fields.level.status == FieldStatus::Missing {
                    fields.level.status = FieldStatus::Unverified;
                }
                warnings.push(
                    "BinXml TemplateInstance encountered; nested template fields marked unverified"
                        .into(),
                );
                // Best-effort skip: template id (u8) + template guid/header varies;
                // stop deep walking this branch by advancing conservatively.
                if i < binxml.len() {
                    i += 1;
                }
                // Attempt to skip a following data length if present (u32).
                if let Some(len) = read_u32_le_opt(binxml, i) {
                    i = i.saturating_add(4).saturating_add(len as usize);
                } else {
                    break;
                }
            }
            0x0d | 0x0e => {
                // Normal/OptionalSubstitution — value not inline.
                if i < binxml.len() {
                    i += 1; // value type / index byte
                }
                warnings.push(
                    "BinXml substitution token encountered; substituted fields remain unverified"
                        .into(),
                );
            }
            other => {
                // Unknown token — stop to avoid mis-parsing.
                warnings.push(format!(
                    "unsupported BinXml token 0x{other:02x}; remaining fields may be incomplete"
                ));
                break;
            }
        }
    }

    for f in [
        &mut fields.channel,
        &mut fields.provider,
        &mut fields.event_id,
        &mut fields.level,
    ] {
        if f.status == FieldStatus::Missing && f.value.is_none() && !fields.saw_template {
            // Leave as Missing/Null — explicitly unavailable without inventing values.
        }
    }
    fields
}

fn assign_system_field(fields: &mut SystemFields, name: &str, value: Value) {
    let lower = name.to_ascii_lowercase();
    let slot = if lower == "channel" {
        Some(&mut fields.channel)
    } else if lower == "provider" || lower == "name" && matches_provider_context(fields) {
        Some(&mut fields.provider)
    } else if lower == "eventid" || lower == "event_id" {
        Some(&mut fields.event_id)
    } else if lower == "level" {
        Some(&mut fields.level)
    } else if lower == "name" {
        // Provider Name attribute commonly appears as Attribute Name under Provider.
        Some(&mut fields.provider)
    } else {
        None
    };
    if let Some(field) = slot {
        if field.value.is_none() {
            field.value = Some(value);
            field.status = FieldStatus::Extracted;
        }
    }
}

fn matches_provider_context(fields: &SystemFields) -> bool {
    fields.provider.value.is_none()
}

fn read_binxml_name(data: &[u8], i: &mut usize) -> Option<String> {
    if *i + 2 > data.len() {
        return None;
    }
    let char_count = u16::from_le_bytes([data[*i], data[*i + 1]]) as usize;
    *i += 2;
    // Optional hash (u32) present in some Name structures after char count when
    // has_more flag set — MS-EVEN Name: length, then UTF-16 chars + null, optionally hash first.
    // libevtx Name: uint16 name_size (chars excl null), then optional uint32 hash when flagged.
    // We accept both: if next bytes look like a hash (when char_count is large), try UTF-16 first.
    let byte_len = char_count.checked_mul(2)?;
    if *i + byte_len + 2 > data.len() {
        return None;
    }
    let mut out = String::new();
    for n in 0..char_count {
        let lo = data[*i + n * 2];
        let hi = data[*i + n * 2 + 1];
        let ch = u16::from_le_bytes([lo, hi]);
        if ch == 0 {
            break;
        }
        if let Some(c) = char::from_u32(u32::from(ch)) {
            out.push(c);
        }
    }
    *i += byte_len;
    // Trailing null wchar
    if *i + 2 <= data.len() {
        *i += 2;
    }
    Some(out)
}

fn decode_binxml_value(vtype: u8, data: &[u8], i: &mut usize) -> Option<Value> {
    match vtype {
        0x01 => Some(Value::Null), // NullType
        0x02 => {
            // StringType: UTF-16LE length-prefixed (uint16 chars) + data
            let chars = read_u16_le_opt(data, *i)? as usize;
            *i += 2;
            let byte_len = chars.checked_mul(2)?;
            if *i + byte_len > data.len() {
                return None;
            }
            let mut s = String::new();
            for n in 0..chars {
                let ch = u16::from_le_bytes([data[*i + n * 2], data[*i + n * 2 + 1]]);
                if ch == 0 {
                    break;
                }
                if let Some(c) = char::from_u32(u32::from(ch)) {
                    s.push(c);
                }
            }
            *i += byte_len;
            Some(Value::String(s))
        }
        0x04 => {
            let v = *data.get(*i)?;
            *i += 1;
            Some(json!(v as i8))
        }
        0x05 => {
            let v = *data.get(*i)?;
            *i += 1;
            Some(json!(v))
        }
        0x06 => {
            let v = read_u16_le_opt(data, *i)? as i16;
            *i += 2;
            Some(json!(v))
        }
        0x07 => {
            let v = read_u16_le_opt(data, *i)?;
            *i += 2;
            Some(json!(v))
        }
        0x08 => {
            let v = read_u32_le_opt(data, *i)? as i32;
            *i += 4;
            Some(json!(v))
        }
        0x09 => {
            let v = read_u32_le_opt(data, *i)?;
            *i += 4;
            Some(json!(v))
        }
        0x0a => {
            let v = read_u64_le_opt(data, *i)? as i64;
            *i += 8;
            Some(json!(v))
        }
        0x0b => {
            let v = read_u64_le_opt(data, *i)?;
            *i += 8;
            Some(json!(v))
        }
        _ => None,
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, IntakeError> {
    read_u16_le_opt(bytes, off).ok_or_else(|| {
        IntakeError::quarantine(QuarantineReason::MalformedEvtx, "truncated u16 field")
    })
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, IntakeError> {
    read_u32_le_opt(bytes, off).ok_or_else(|| {
        IntakeError::quarantine(QuarantineReason::MalformedEvtx, "truncated u32 field")
    })
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, IntakeError> {
    read_u64_le_opt(bytes, off).ok_or_else(|| {
        IntakeError::quarantine(QuarantineReason::MalformedEvtx, "truncated u64 field")
    })
}

fn read_u16_le_opt(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le_opt(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le_opt(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off + 8)?;
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(slice);
    Some(u64::from_le_bytes(buf))
}

fn filetime_to_rfc3339(filetime: u64, warnings: &mut Vec<String>) -> Option<String> {
    // Windows FILETIME: 100-ns intervals since 1601-01-01.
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

/// Build a minimal valid synthetic EVTX for tests (not a Windows dump).
///
/// Layout matches the documented file/chunk/record offsets used by [`parse_evtx`].
/// Uses a compact header block (4096) and a truncated trailing chunk buffer sized
/// to the record (still parsed with standard 64KiB chunk stride when present).
#[must_use]
pub fn build_synthetic_evtx(
    channel: &str,
    provider: &str,
    event_id: u16,
    level: u8,
    record_id: u64,
    filetime: u64,
) -> Vec<u8> {
    let binxml = encode_simple_system_binxml(channel, provider, event_id, level);
    let rec_size = 24 + binxml.len() + 4;
    let mut record = Vec::with_capacity(rec_size);
    record.extend_from_slice(&RECORD_MAGIC);
    record.extend_from_slice(&(rec_size as u32).to_le_bytes());
    record.extend_from_slice(&record_id.to_le_bytes());
    record.extend_from_slice(&filetime.to_le_bytes());
    record.extend_from_slice(&binxml);
    record.extend_from_slice(&(rec_size as u32).to_le_bytes());

    let header_block_size: u16 = 4096;
    // Allocate only enough for the header block + one partial chunk containing the record.
    // Parser reads `usable = chunk.len().min(CHUNK_SIZE)`, so a shorter buffer is valid.
    let chunk_bytes = RECORD_DATA_START + record.len();
    let mut file = vec![0_u8; header_block_size as usize + chunk_bytes];
    // File header
    file[..8].copy_from_slice(EVTX_MAGIC);
    file[0x08..0x10].copy_from_slice(&0_u64.to_le_bytes()); // first chunk
    file[0x10..0x18].copy_from_slice(&0_u64.to_le_bytes()); // last chunk
    file[0x18..0x20].copy_from_slice(&(record_id + 1).to_le_bytes());
    file[0x20..0x24].copy_from_slice(&128_u32.to_le_bytes()); // header_size
    file[0x24..0x26].copy_from_slice(&1_u16.to_le_bytes()); // minor
    file[0x26..0x28].copy_from_slice(&3_u16.to_le_bytes()); // major
    file[0x28..0x2a].copy_from_slice(&header_block_size.to_le_bytes());
    file[0x2a..0x2c].copy_from_slice(&1_u16.to_le_bytes()); // number of chunks

    let chunk_off = header_block_size as usize;
    let chunk = &mut file[chunk_off..];
    chunk[..8].copy_from_slice(CHUNK_MAGIC);
    chunk[0x08..0x10].copy_from_slice(&1_u64.to_le_bytes()); // first event number
    chunk[0x10..0x18].copy_from_slice(&1_u64.to_le_bytes()); // last event number
    chunk[0x18..0x20].copy_from_slice(&record_id.to_le_bytes());
    chunk[0x20..0x28].copy_from_slice(&record_id.to_le_bytes());
    chunk[0x28..0x2c].copy_from_slice(&128_u32.to_le_bytes()); // chunk header size
    let last_data_off = (RECORD_DATA_START + record.len() - 1) as u32;
    chunk[0x2c..0x30].copy_from_slice(&last_data_off.to_le_bytes());
    chunk[RECORD_DATA_START..RECORD_DATA_START + record.len()].copy_from_slice(&record);
    file
}

fn encode_simple_system_binxml(channel: &str, provider: &str, event_id: u16, level: u8) -> Vec<u8> {
    // FragmentHeader: 0x0f, major=1, minor=1, flags=0
    let mut out = vec![0x0f, 1, 1, 0];

    fn push_element(out: &mut Vec<u8>, name: &str, vtype: u8, encode: impl FnOnce(&mut Vec<u8>)) {
        out.push(0x01); // OpenStartElement
        out.extend_from_slice(&0xffff_u16.to_le_bytes()); // no dependency
        let size_pos = out.len();
        out.extend_from_slice(&0_u32.to_le_bytes());
        write_name(out, name);
        out.push(0x02); // CloseStartElement
        out.push(0x05); // Value
        out.push(vtype);
        encode(out);
        out.push(0x04); // EndElement
        let size = (out.len() - size_pos - 4) as u32;
        out[size_pos..size_pos + 4].copy_from_slice(&size.to_le_bytes());
    }

    push_element(&mut out, "Channel", 0x02, |o| {
        write_utf16_string(o, channel);
    });
    // Provider with Name attribute
    {
        out.push(0x01);
        out.extend_from_slice(&0xffff_u16.to_le_bytes());
        let size_pos = out.len();
        out.extend_from_slice(&0_u32.to_le_bytes());
        write_name(&mut out, "Provider");
        out.push(0x06); // Attribute
        write_name(&mut out, "Name");
        out.push(0x05);
        out.push(0x02);
        write_utf16_string(&mut out, provider);
        out.push(0x02); // CloseStartElement
        out.push(0x04); // EndElement (empty body)
        let size = (out.len() - size_pos - 4) as u32;
        out[size_pos..size_pos + 4].copy_from_slice(&size.to_le_bytes());
    }
    push_element(&mut out, "EventID", 0x07, |o| {
        o.extend_from_slice(&event_id.to_le_bytes());
    });
    push_element(&mut out, "Level", 0x05, |o| o.push(level));
    out.push(0x00); // EOF
    out
}

fn write_name(out: &mut Vec<u8>, name: &str) {
    let chars: Vec<u16> = name.encode_utf16().collect();
    out.extend_from_slice(&(chars.len() as u16).to_le_bytes());
    for ch in chars {
        out.extend_from_slice(&ch.to_le_bytes());
    }
    out.extend_from_slice(&0_u16.to_le_bytes());
}

fn write_utf16_string(out: &mut Vec<u8>, value: &str) {
    let chars: Vec<u16> = value.encode_utf16().collect();
    out.extend_from_slice(&(chars.len() as u16).to_le_bytes());
    for ch in chars {
        out.extend_from_slice(&ch.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::IntakeLimits;
    use crate::manifest::{base_manifest, ManifestKind};
    use crate::types::{DetectedFormat, SourceType};
    use std::path::Path;
    use std::time::Instant;

    fn ctx(limits: &IntakeLimits) -> ParseContext<'_> {
        ParseContext::for_tests(limits, Path::new("/tmp"), Instant::now())
    }

    #[test]
    fn synthetic_evtx_extracts_system_fields() {
        // 2020-01-01T00:00:00Z as FILETIME
        let filetime = 132_223_344_000_000_000_u64;
        let bytes = build_synthetic_evtx(
            "Security",
            "Microsoft-Windows-Security-Auditing",
            4624,
            0,
            42,
            filetime,
        );
        let limits = IntakeLimits::production();
        let c = ctx(&limits);
        let manifest = base_manifest(
            "018f0000-0000-7000-8000-000000000001",
            "inline:test.evtx",
            "bytes",
            "CASE",
            "test.evtx",
            "test.evtx",
            DetectedFormat::Evtx,
            Some("application/x-ms-evtx".into()),
            bytes.len() as u64,
            Some("a".repeat(64)),
            None,
            Map::new(),
            ManifestKind::EvtxFile,
        );
        let out = parse_evtx(&bytes, manifest, &c).unwrap();
        assert_eq!(out.records.len(), 1);
        let rec = &out.records[0];
        assert_eq!(rec.get("record_id"), Some(&json!(42)));
        assert_eq!(rec.get("channel"), Some(&json!("Security")));
        assert_eq!(
            rec.get("provider"),
            Some(&json!("Microsoft-Windows-Security-Auditing"))
        );
        assert_eq!(rec.get("event_id"), Some(&json!(4624)));
        assert_eq!(rec.get("level"), Some(&json!(0)));
        assert!(rec.get("timestamp").and_then(Value::as_str).is_some());
        let _ = SourceType::Bytes;
    }
}
