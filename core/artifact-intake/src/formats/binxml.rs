//! Bounded decoder for EVTX binary XML.
//!
//! Extracts `System` identifiers and `EventData` / `UserData` values as data only.
//! Every read is bounds-checked, nesting is capped, and each record has a token budget, so
//! hostile template graphs cannot recurse or expand without limit.
//! Event strings are never executed or interpreted as commands.

use std::cell::Cell;

const MAX_DEPTH: u32 = 16;
const TOKEN_BUDGET: u32 = 50_000;
const MAX_FIELD_CHARS: usize = 4_096;
/// Values kept per record in each of `event_data` and `other_fields`.
const MAX_EVENT_DATA_FIELDS: usize = 256;

/// Errors a caller may need to tell apart from malformed input.
pub(crate) const EVENT_DATA_LIMIT: &str = "event data exceeds the configured size limit";
pub(crate) const MESSAGE_LIMIT: &str = "rendered message exceeds the configured size limit";
pub(crate) const FIELD_COUNT_LIMIT: &str = "event data field count limit reached";

const LOSSY_TEXT: &str = "text is not valid Unicode; see the raw record for the original bytes";
const LONG_NAME: &str = "an element or attribute name was cut to 64 characters";
const UNSUPPORTED_TYPE: &str = "unsupported value type kept as hexadecimal bytes";
const INSTRUCTION: &str = "a processing instruction was not normalized";
/// Longest name prefix kept. Every name this decoder compares is shorter, so cutting a name
/// cannot make it match, and hostile records cannot fill the element path with long names.
const MAX_NAME_CHARS: usize = 64;

type Result<T> = std::result::Result<T, &'static str>;

/// Fields read from `Event/System` (intake subset plus Prompt 08 identifiers).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct SystemFields {
    pub(crate) channel: Option<String>,
    pub(crate) provider: Option<String>,
    pub(crate) provider_guid: Option<String>,
    pub(crate) event_id: Option<String>,
    pub(crate) event_version: Option<String>,
    pub(crate) level: Option<String>,
    pub(crate) task: Option<String>,
    pub(crate) opcode: Option<String>,
    pub(crate) keywords: Option<String>,
    pub(crate) record_id: Option<String>,
    pub(crate) computer: Option<String>,
    pub(crate) user_identifier: Option<String>,
    pub(crate) process_id: Option<String>,
    pub(crate) thread_id: Option<String>,
    pub(crate) activity_id: Option<String>,
    pub(crate) related_activity_id: Option<String>,
}

/// One EventData / UserData field preserved without interpreting its meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EventDataField {
    /// Field name when the source provides one.
    pub(crate) name: Option<String>,
    /// Decoded value text, or hex for binary, or null marker.
    pub(crate) value: Option<String>,
    /// How `value` was derived from the source bytes.
    pub(crate) encoding: EventDataEncoding,
}

/// Encoding label for a preserved event-data value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EventDataEncoding {
    /// UTF-16 / ANSI text preserved as Unicode text.
    Utf16,
    /// Numeric / boolean / GUID / SID rendered as a stable string form.
    TypedString,
    /// Opaque bytes preserved as lowercase hex.
    Hex,
    /// Explicit null value in the source.
    NullValue,
    /// Value type present but not converted; bytes preserved as hex when available.
    Unsupported,
}

/// Full decode of one EVTX record's binary XML body.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct DecodedEvent {
    /// System identifiers.
    pub(crate) system: SystemFields,
    /// EventData / UserData fields in encounter order.
    pub(crate) event_data: Vec<EventDataField>,
    /// Every other value in the record, named by its element path.
    pub(crate) other_fields: Vec<EventDataField>,
    /// `TimeCreated/@SystemTime` as FILETIME ticks.
    pub(crate) system_time: Option<u64>,
    /// Optional rendered message text when present in the record (rare in raw EVTX).
    pub(crate) rendered_message: Option<String>,
    /// Non-fatal decode notes that must not be discarded.
    pub(crate) warnings: Vec<&'static str>,
}

/// Per-record size limits of a full decode, in bytes of decoded text.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ValueLimits {
    /// All field names and values together.
    pub(crate) event_data: usize,
    /// Rendered message.
    pub(crate) message: usize,
}

struct Substitution {
    kind: u8,
    start: usize,
    len: usize,
}

/// State of one open element, kept in step with the element path.
#[derive(Default)]
struct Frame {
    /// `Name` attribute of a `Data` element.
    name: Option<String>,
    /// Field that receives further text of this element.
    field: Option<usize>,
    has_children: bool,
}

/// Where a value belongs in the decoded event.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Region {
    EventData,
    Message,
    Other,
}

struct Decoder<'a> {
    chunk: &'a [u8],
    budget: u32,
    path: Vec<String>,
    frames: Vec<Frame>,
    /// Field that receives further text of the current attribute.
    attribute_field: Option<usize>,
    field_bytes: usize,
    lossy: Cell<bool>,
    long_name: Cell<bool>,
    out: DecodedEvent,
    /// Absent on the intake path, which reads only the System identifiers it requires.
    limits: Option<ValueLimits>,
}

/// Decode one record's binary XML for intake (System subset only).
pub(super) fn decode_system(chunk: &[u8], start: usize, end: usize) -> Result<SystemFields> {
    Ok(decode(chunk, start, end, None)?.system)
}

/// Decode every value in one record's binary XML.
///
/// A value is returned in one of the event's fields, noted in its warnings, or fails the record.
pub(crate) fn decode_event(
    chunk: &[u8],
    start: usize,
    end: usize,
    limits: ValueLimits,
) -> Result<DecodedEvent> {
    decode(chunk, start, end, Some(limits))
}

fn decode(
    chunk: &[u8],
    start: usize,
    end: usize,
    limits: Option<ValueLimits>,
) -> Result<DecodedEvent> {
    let mut decoder = Decoder {
        chunk,
        budget: TOKEN_BUDGET,
        path: Vec::new(),
        frames: Vec::new(),
        attribute_field: None,
        field_bytes: 0,
        lossy: Cell::new(false),
        long_name: Cell::new(false),
        out: DecodedEvent::default(),
        limits,
    };
    decoder.fragment(start, end, &[], false, 0)?;
    if !decoder.path.is_empty() {
        return Err("unbalanced binary XML elements");
    }
    if decoder.lossy.get() {
        decoder.warn(LOSSY_TEXT);
    }
    if decoder.long_name.get() {
        decoder.warn(LONG_NAME);
    }
    Ok(decoder.out)
}

impl Decoder<'_> {
    fn bytes(&self, at: usize, len: usize) -> Result<&[u8]> {
        at.checked_add(len)
            .and_then(|end| self.chunk.get(at..end))
            .ok_or("binary XML read past the chunk")
    }

    fn u8(&self, at: &mut usize) -> Result<u8> {
        let value = self.bytes(*at, 1)?[0];
        *at += 1;
        Ok(value)
    }

    fn u16(&self, at: &mut usize) -> Result<u16> {
        let raw = self.bytes(*at, 2)?;
        let value = u16::from_le_bytes([raw[0], raw[1]]);
        *at += 2;
        Ok(value)
    }

    fn u32(&self, at: &mut usize) -> Result<u32> {
        let raw = self.bytes(*at, 4)?;
        let value = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        *at += 4;
        Ok(value)
    }

    fn utf16(&self, at: usize, chars: usize) -> Result<String> {
        let raw = self.bytes(at, chars * 2)?;
        let units = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        Ok(char::decode_utf16(units)
            .map(|c| {
                c.unwrap_or_else(|_| {
                    self.lossy.set(true);
                    char::REPLACEMENT_CHARACTER
                })
            })
            .collect())
    }

    /// Read a name reference; the name itself may be stored inline at the cursor.
    fn name(&self, at: &mut usize) -> Result<String> {
        let offset = self.u32(at)? as usize;
        let mut cursor = offset + 6;
        let chars = usize::from(self.u16(&mut cursor)?);
        self.bytes(cursor, chars * 2)?;
        if chars > MAX_NAME_CHARS {
            self.long_name.set(true);
        }
        let name = self.utf16(cursor, chars.min(MAX_NAME_CHARS))?;
        if offset == *at {
            *at = cursor + chars * 2 + 2;
        }
        Ok(name)
    }

    fn fragment(
        &mut self,
        start: usize,
        end: usize,
        subs: &[Substitution],
        in_value: bool,
        depth: u32,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err("binary XML nesting limit reached");
        }
        if end > self.chunk.len() {
            return Err("binary XML fragment leaves the chunk");
        }
        let base = self.path.len();
        let mut at = start;
        let mut attribute: Option<String> = None;
        while at < end {
            self.budget = self
                .budget
                .checked_sub(1)
                .ok_or("binary XML token budget exhausted")?;
            let token = self.u8(&mut at)?;
            match token {
                0x00 => break,
                0x01 | 0x41 => {
                    attribute = None;
                    let name = self.open_element(&mut at, token & 0x40 != 0, in_value)?;
                    if let Some(parent) = self.frames.last_mut() {
                        parent.has_children = true;
                    }
                    self.path.push(name);
                    self.frames.push(Frame::default());
                }
                0x02 => attribute = None,
                0x03 | 0x04 => {
                    attribute = None;
                    if self.path.len() <= base {
                        return Err("unbalanced binary XML elements");
                    }
                    self.close_element()?;
                }
                0x05 | 0x45 => {
                    let kind = self.u8(&mut at)?;
                    let len = self.inline_len(kind, &mut at)?;
                    self.value(kind, at, len, attribute.as_deref(), depth)?;
                    at += len;
                }
                0x06 | 0x46 => {
                    attribute = Some(self.name(&mut at)?);
                    self.attribute_field = None;
                }
                0x07 | 0x47 => {
                    let chars = usize::from(self.u16(&mut at)?);
                    self.value(0x01, at, chars * 2, attribute.as_deref(), depth)?;
                    at += chars * 2;
                }
                0x08 | 0x48 => {
                    let unit = u32::from(self.u16(&mut at)?);
                    let text = char::from_u32(unit).ok_or("invalid character reference")?;
                    self.emit_text(&text.to_string(), attribute.as_deref())?;
                }
                0x09 | 0x49 => {
                    let text = match self.name(&mut at)?.as_str() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        _ => return Err("unknown entity reference"),
                    };
                    self.emit_text(text, attribute.as_deref())?;
                }
                0x0a => {
                    self.name(&mut at)?;
                    self.warn(INSTRUCTION);
                }
                0x0b => {
                    let chars = usize::from(self.u16(&mut at)?);
                    self.bytes(at, chars * 2)?;
                    at += chars * 2;
                }
                0x0c => self.template(&mut at, depth)?,
                0x0d | 0x0e => {
                    let index = usize::from(self.u16(&mut at)?);
                    self.u8(&mut at)?;
                    let sub = subs.get(index).ok_or("substitution index out of range")?;
                    self.value(sub.kind, sub.start, sub.len, attribute.as_deref(), depth)?;
                }
                0x0f => {
                    self.bytes(at, 3)?;
                    at += 3;
                }
                _ => return Err("unknown binary XML token"),
            }
        }
        if self.path.len() == base {
            Ok(())
        } else {
            Err("unbalanced binary XML elements")
        }
    }

    fn open_element(&self, at: &mut usize, has_attributes: bool, in_value: bool) -> Result<String> {
        let start = *at;
        if !in_value {
            self.u16(at)?;
        }
        // The dependency identifier is sometimes absent; a size larger than the chunk is
        // the sign that the wrong bytes were read.
        if self.u32(at)? as usize >= self.chunk.len() {
            if in_value {
                return Err("element size leaves the chunk");
            }
            *at = start;
            return self.open_element(at, has_attributes, true);
        }
        let name = self.name(at)?;
        if has_attributes {
            self.u32(at)?;
        }
        Ok(name)
    }

    fn template(&mut self, at: &mut usize, depth: u32) -> Result<()> {
        self.u8(at)?;
        self.u32(at)?;
        let definition = self.u32(at)? as usize;
        let mut size_at = definition + 20;
        let size = self.u32(&mut size_at)? as usize;
        let body = size_at;
        let body_end = body.checked_add(size).ok_or("template size overflow")?;
        if *at == definition {
            *at = body_end;
        }
        let count = self.u32(at)? as usize;
        self.bytes(*at, count.checked_mul(4).ok_or("template count overflow")?)?;
        let mut value_at = *at + count * 4;
        let mut subs = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(self.u16(at)?);
            let kind = self.u8(at)?;
            self.u8(at)?;
            self.bytes(value_at, len)?;
            subs.push(Substitution {
                kind,
                start: value_at,
                len,
            });
            value_at += len;
        }
        *at = value_at;
        self.fragment(body, body_end, &subs, false, depth + 1)
    }

    fn inline_len(&self, kind: u8, at: &mut usize) -> Result<usize> {
        Ok(match kind {
            0x00 => 0,
            0x01 => usize::from(self.u16(at)?) * 2,
            0x02 | 0x0e => usize::from(self.u16(at)?),
            0x03 | 0x04 => 1,
            0x05 | 0x06 => 2,
            0x07 | 0x08 | 0x0b | 0x0d | 0x14 => 4,
            0x09 | 0x0a | 0x0c | 0x11 | 0x15 => 8,
            0x0f | 0x12 => 16,
            _ => return Err("unsupported inline value type"),
        })
    }

    fn value(
        &mut self,
        kind: u8,
        start: usize,
        len: usize,
        attribute: Option<&str>,
        depth: u32,
    ) -> Result<()> {
        if kind == 0x21 {
            return self.fragment(start, start + len, &[], true, depth + 1);
        }
        if let Some(slot) = self.system_slot(attribute) {
            return self.system_value(slot, kind, start, len, attribute);
        }
        if self.limits.is_none() {
            return Ok(());
        }
        if kind == 0x11 && attribute == Some("SystemTime") && self.path_is(&["TimeCreated"]) {
            if let Ok(raw) = self.bytes(start, len)?.try_into() {
                self.out.system_time = Some(u64::from_le_bytes(raw));
            }
        }
        if kind == 0x81 {
            return self.string_array(start, len, attribute);
        }
        let (text, encoding) = self.render(kind, start, len)?;
        self.keep(text, encoding, attribute)
    }

    /// True for `Event/System/<name>`.
    fn path_is(&self, name: &[&str]) -> bool {
        self.path.len() == 2 + name.len()
            && self.path[0] == "Event"
            && self.path[1] == "System"
            && self.path[2..].iter().eq(name)
    }

    fn system_value(
        &mut self,
        slot: SystemSlot,
        kind: u8,
        start: usize,
        len: usize,
        attribute: Option<&str>,
    ) -> Result<()> {
        if kind == 0x00 {
            return Ok(());
        }
        let raw = self.bytes(start, len)?;
        let text = match (kind, len) {
            (0x01, _) => self.utf16(start, len / 2)?,
            (0x04, 1) | (0x06, 2) | (0x08, 4) | (0x0a, 8) => {
                let mut wide = [0; 8];
                wide[..len].copy_from_slice(raw);
                u64::from_le_bytes(wide).to_string()
            }
            _ if slot.required_for_intake() => {
                return Err("unsupported value type in a System field");
            }
            _ if self.limits.is_none() => return Ok(()),
            _ => match self.render(kind, start, len)? {
                (Some(text), EventDataEncoding::Utf16 | EventDataEncoding::TypedString) => text,
                // Bytes are not an identifier, so they are kept beside the empty field.
                (text, encoding) => {
                    self.push_field(Region::Other, attribute, text, encoding)?;
                    return Ok(());
                }
            },
        };
        self.system_text(slot, text.trim_end_matches('\0'))
    }

    fn system_text(&mut self, slot: SystemSlot, text: &str) -> Result<()> {
        let current = slot
            .target(&mut self.out.system)
            .get_or_insert_with(String::new);
        if current.len() + text.len() > MAX_FIELD_CHARS {
            return Err("System field is too long");
        }
        current.push_str(text);
        Ok(())
    }

    /// Classic events store their insertion strings as one array of NUL-terminated strings.
    fn string_array(&mut self, start: usize, len: usize, attribute: Option<&str>) -> Result<()> {
        if len % 2 != 0 {
            let raw = hex::encode(self.bytes(start, len)?);
            self.warn(UNSUPPORTED_TYPE);
            return self.keep(Some(raw), EventDataEncoding::Unsupported, attribute);
        }
        let raw = self.bytes(start, len)?;
        let mut bounds = Vec::new();
        let mut from = 0;
        for (index, unit) in raw.chunks_exact(2).enumerate() {
            if unit == [0, 0] {
                bounds.push((from, index - from));
                from = index + 1;
                if bounds.len() > MAX_EVENT_DATA_FIELDS {
                    return Err(FIELD_COUNT_LIMIT);
                }
            }
        }
        if from < len / 2 {
            bounds.push((from, len / 2 - from));
        }
        for (from, chars) in bounds {
            let (text, encoding) = self.render(0x01, start + from * 2, chars * 2)?;
            let region = self.region(attribute);
            if region == Region::Message {
                self.message(text.as_deref().unwrap_or_default())?;
            } else {
                let index = self.push_field(region, attribute, text, encoding)?;
                self.set_open_field(attribute, index);
            }
        }
        Ok(())
    }

    /// Convert a value to text. Bytes that have no exact text form are returned as hexadecimal.
    fn render(
        &mut self,
        kind: u8,
        start: usize,
        len: usize,
    ) -> Result<(Option<String>, EventDataEncoding)> {
        let raw = self.bytes(start, len)?;
        let typed = match (kind, len) {
            (0x00, _) => return Ok((None, EventDataEncoding::NullValue)),
            (0x01, _) => {
                let earlier = self.lossy.replace(false);
                let text = self.utf16(start, len / 2)?;
                let lossy = self.lossy.replace(earlier) || len % 2 != 0;
                if lossy {
                    let raw = hex::encode(raw);
                    self.warn("text is not valid UTF-16 and was kept as hexadecimal bytes");
                    return Ok((Some(raw), EventDataEncoding::Hex));
                }
                let text = text.strip_suffix('\0').unwrap_or(&text).to_string();
                return Ok((Some(text), EventDataEncoding::Utf16));
            }
            (0x02, _) => {
                let text = raw.strip_suffix(&[0]).unwrap_or(raw);
                if text.is_ascii() {
                    let text = String::from_utf8_lossy(text).into_owned();
                    return Ok((Some(text), EventDataEncoding::Utf16));
                }
                let raw = hex::encode(raw);
                self.warn("ANSI text has no recorded code page and was kept as hexadecimal bytes");
                return Ok((Some(raw), EventDataEncoding::Hex));
            }
            (0x0e, _) => return Ok((Some(hex::encode(raw)), EventDataEncoding::Hex)),
            (0x03, 1) => Some(i8::from_le_bytes([raw[0]]).to_string()),
            (0x04, 1) => Some(raw[0].to_string()),
            (0x05, 2) => Some(i16::from_le_bytes([raw[0], raw[1]]).to_string()),
            (0x06, 2) => Some(u16::from_le_bytes([raw[0], raw[1]]).to_string()),
            (0x07, 4) => Some(i32::from_le_bytes(array(raw)).to_string()),
            (0x08, 4) => Some(u32::from_le_bytes(array(raw)).to_string()),
            (0x09, 8) => Some(i64::from_le_bytes(array(raw)).to_string()),
            (0x0a | 0x11, 8) => Some(u64::from_le_bytes(array(raw)).to_string()),
            (0x0b, 4) => Some(f32::from_le_bytes(array(raw)).to_string()),
            (0x0c, 8) => Some(f64::from_le_bytes(array(raw)).to_string()),
            (0x0d, 1 | 4) => match raw.split_first() {
                Some((0, rest)) if rest.iter().all(|b| *b == 0) => Some("false".into()),
                Some((1, rest)) if rest.iter().all(|b| *b == 0) => Some("true".into()),
                _ => None,
            },
            (0x0f, 16) => Some(format_guid(raw)),
            (0x10 | 0x14, 4) => Some(format!("0x{:x}", u32::from_le_bytes(array(raw)))),
            (0x10 | 0x15, 8) => Some(format!("0x{:x}", u64::from_le_bytes(array(raw)))),
            (0x13, _) => format_sid(raw),
            _ => None,
        };
        if typed.is_some() {
            return Ok((typed, EventDataEncoding::TypedString));
        }
        let raw = hex::encode(raw);
        self.warn(UNSUPPORTED_TYPE);
        Ok((Some(raw), EventDataEncoding::Unsupported))
    }

    fn emit_text(&mut self, text: &str, attribute: Option<&str>) -> Result<()> {
        if let Some(slot) = self.system_slot(attribute) {
            return self.system_text(slot, text);
        }
        if self.limits.is_none() {
            return Ok(());
        }
        self.keep(Some(text.into()), EventDataEncoding::Utf16, attribute)
    }

    /// Keep one value of a full decode in the field its position calls for.
    fn keep(
        &mut self,
        text: Option<String>,
        encoding: EventDataEncoding,
        attribute: Option<&str>,
    ) -> Result<()> {
        let region = self.region(attribute);
        if region == Region::Message {
            return self.message(text.as_deref().unwrap_or_default());
        }
        let is_text = encoding == EventDataEncoding::Utf16;
        if attribute == Some("Name")
            && region == Region::EventData
            && self.path.len() > 2
            && self.path.last().is_some_and(|name| name == "Data")
            && is_text
        {
            let text = text.unwrap_or_default();
            self.charge(text.len())?;
            if let Some(frame) = self.frames.last_mut() {
                frame.name.get_or_insert_with(String::new).push_str(&text);
            }
            return Ok(());
        }
        // Text split over several tokens is one value.
        let open = match attribute {
            Some(_) => self.attribute_field,
            None => self.frames.last().and_then(|frame| frame.field),
        };
        if let (Some(index), Some(more), true) = (open, &text, is_text) {
            let fields = self.fields(region);
            if fields[index].encoding == EventDataEncoding::Utf16 {
                self.charge(more.len())?;
                if let Some(value) = &mut self.fields(region)[index].value {
                    value.push_str(more);
                }
                return Ok(());
            }
        }
        // Windows omits an optional attribute whose value is null.
        if text.is_none() && region == Region::Other {
            return Ok(());
        }
        let index = self.push_field(region, attribute, text, encoding)?;
        self.set_open_field(attribute, index);
        Ok(())
    }

    fn set_open_field(&mut self, attribute: Option<&str>, index: usize) {
        if attribute.is_some() {
            self.attribute_field = Some(index);
        } else if let Some(frame) = self.frames.last_mut() {
            frame.field = Some(index);
        }
    }

    fn close_element(&mut self) -> Result<()> {
        // An empty data element is a value the source recorded as empty.
        let empty = self
            .frames
            .last()
            .is_some_and(|frame| frame.field.is_none() && !frame.has_children);
        if empty
            && self.limits.is_some()
            && self.path.len() > 2
            && self.region(None) == Region::EventData
        {
            self.push_field(Region::EventData, None, None, EventDataEncoding::NullValue)?;
        }
        self.path.pop();
        self.frames.pop();
        Ok(())
    }

    fn message(&mut self, text: &str) -> Result<()> {
        let limit = self.limits.map_or(0, |limits| limits.message);
        let current = self.out.rendered_message.get_or_insert_with(String::new);
        if current.len() + text.len() > limit {
            return Err(MESSAGE_LIMIT);
        }
        current.push_str(text);
        Ok(())
    }

    fn fields(&mut self, region: Region) -> &mut Vec<EventDataField> {
        if region == Region::EventData {
            &mut self.out.event_data
        } else {
            &mut self.out.other_fields
        }
    }

    fn push_field(
        &mut self,
        region: Region,
        attribute: Option<&str>,
        value: Option<String>,
        encoding: EventDataEncoding,
    ) -> Result<usize> {
        if self.fields(region).len() >= MAX_EVENT_DATA_FIELDS {
            return Err(FIELD_COUNT_LIMIT);
        }
        self.charge(value.as_ref().map_or(0, String::len))?;
        let name = self.field_name(region, attribute)?;
        let fields = self.fields(region);
        fields.push(EventDataField {
            name,
            value,
            encoding,
        });
        Ok(fields.len() - 1)
    }

    /// `Name` of a `Data` element, or the element path below the region with any attribute.
    fn field_name(&mut self, region: Region, attribute: Option<&str>) -> Result<Option<String>> {
        let named = self.frames.last().and_then(|frame| frame.name.as_ref());
        if let (Some(name), None, Region::EventData) = (named, attribute, region) {
            let name = name.clone();
            self.charge(name.len())?;
            return Ok(Some(name));
        }
        let below = if region == Region::EventData { 2 } else { 0 };
        let path = &self.path[below.min(self.path.len())..];
        if attribute.is_none()
            && region == Region::EventData
            && (path.is_empty() || (path.len() == 1 && path[0] == "Data"))
        {
            return Ok(None);
        }
        let size = path.iter().map(|name| name.len() + 1).sum::<usize>()
            + attribute.map_or(0, |name| name.len() + 1);
        self.charge(size)?;
        let mut name = self.path[below.min(self.path.len())..].join("/");
        if let Some(attribute) = attribute {
            if !name.is_empty() {
                name.push('/');
            }
            name.push('@');
            name.push_str(attribute);
        }
        Ok(Some(name))
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        let total = self.field_bytes.saturating_add(bytes);
        if total > self.limits.map_or(0, |limits| limits.event_data) {
            return Err(EVENT_DATA_LIMIT);
        }
        self.field_bytes = total;
        Ok(())
    }

    fn warn(&mut self, warning: &'static str) {
        if !self.out.warnings.contains(&warning) {
            self.out.warnings.push(warning);
        }
    }

    fn region(&self, attribute: Option<&str>) -> Region {
        let path: Vec<&str> = self.path.iter().take(4).map(String::as_str).collect();
        match path.as_slice() {
            ["Event", "EventData" | "UserData", ..] => Region::EventData,
            ["Event", "Message"] | ["Event", "RenderingInfo", "Message"] if attribute.is_none() => {
                Region::Message
            }
            _ => Region::Other,
        }
    }

    fn system_slot(&self, attribute: Option<&str>) -> Option<SystemSlot> {
        let path = self.path.as_slice();
        match path {
            [event, system, name] if event == "Event" && system == "System" => {
                match (name.as_str(), attribute) {
                    ("Provider", Some("Name")) => Some(SystemSlot::Provider),
                    ("Provider", Some("Guid")) => Some(SystemSlot::ProviderGuid),
                    ("EventID", None) => Some(SystemSlot::EventId),
                    ("Version", None) => Some(SystemSlot::EventVersion),
                    ("Level", None) => Some(SystemSlot::Level),
                    ("Task", None) => Some(SystemSlot::Task),
                    ("Opcode", None) => Some(SystemSlot::Opcode),
                    ("Keywords", None) => Some(SystemSlot::Keywords),
                    ("EventRecordID", None) => Some(SystemSlot::RecordId),
                    ("Channel", None) => Some(SystemSlot::Channel),
                    ("Computer", None) => Some(SystemSlot::Computer),
                    ("Execution", Some("ProcessID")) => Some(SystemSlot::ProcessId),
                    ("Execution", Some("ThreadID")) => Some(SystemSlot::ThreadId),
                    ("Correlation", Some("ActivityID")) => Some(SystemSlot::ActivityId),
                    ("Correlation", Some("RelatedActivityID")) => {
                        Some(SystemSlot::RelatedActivityId)
                    }
                    ("Security", Some("UserID")) => Some(SystemSlot::UserIdentifier),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum SystemSlot {
    Provider,
    ProviderGuid,
    EventId,
    EventVersion,
    Level,
    Task,
    Opcode,
    Keywords,
    RecordId,
    Channel,
    Computer,
    UserIdentifier,
    ProcessId,
    ThreadId,
    ActivityId,
    RelatedActivityId,
}

impl SystemSlot {
    fn required_for_intake(self) -> bool {
        matches!(
            self,
            Self::Provider | Self::EventId | Self::Level | Self::RecordId | Self::Channel
        )
    }

    fn target(self, fields: &mut SystemFields) -> &mut Option<String> {
        match self {
            Self::Provider => &mut fields.provider,
            Self::ProviderGuid => &mut fields.provider_guid,
            Self::EventId => &mut fields.event_id,
            Self::EventVersion => &mut fields.event_version,
            Self::Level => &mut fields.level,
            Self::Task => &mut fields.task,
            Self::Opcode => &mut fields.opcode,
            Self::Keywords => &mut fields.keywords,
            Self::RecordId => &mut fields.record_id,
            Self::Channel => &mut fields.channel,
            Self::Computer => &mut fields.computer,
            Self::UserIdentifier => &mut fields.user_identifier,
            Self::ProcessId => &mut fields.process_id,
            Self::ThreadId => &mut fields.thread_id,
            Self::ActivityId => &mut fields.activity_id,
            Self::RelatedActivityId => &mut fields.related_activity_id,
        }
    }
}

fn format_guid(raw: &[u8]) -> String {
    // Windows GUID wire order: Data1 LE, Data2 LE, Data3 LE, Data4 BE bytes.
    let d1 = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let d2 = u16::from_le_bytes([raw[4], raw[5]]);
    let d3 = u16::from_le_bytes([raw[6], raw[7]]);
    format!(
        "{{{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    )
}

/// `raw` must be exactly `N` bytes long.
fn array<const N: usize>(raw: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(raw);
    out
}

/// A SID whose length matches its sub-authority count exactly.
fn format_sid(raw: &[u8]) -> Option<String> {
    let count = usize::from(*raw.get(1)?);
    if raw.len() != 8 + count * 4 {
        return None;
    }
    let authority = raw[2..8]
        .iter()
        .fold(0_u64, |sum, byte| sum << 8 | u64::from(*byte));
    let mut out = format!("S-{}-{authority}", raw[0]);
    for sub in raw[8..].chunks_exact(4) {
        out.push('-');
        out.push_str(&u32::from_le_bytes(array(sub)).to_string());
    }
    Some(out)
}
