//! Bounded decoder for EVTX binary XML.
//!
//! Extracts `System` identifiers and `EventData` / `UserData` values as data only.
//! Every read is bounds-checked, nesting is capped, and each record has a token budget, so
//! hostile template graphs cannot recurse or expand without limit.
//! Event strings are never executed or interpreted as commands.

const MAX_DEPTH: u32 = 16;
const TOKEN_BUDGET: u32 = 50_000;
const MAX_FIELD_CHARS: usize = 4_096;
const MAX_EVENT_DATA_FIELDS: usize = 256;
const MAX_EVENT_DATA_CHARS: usize = 65_536;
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
    /// Optional rendered message text when present in the record (rare in raw EVTX).
    pub(crate) rendered_message: Option<String>,
    /// Non-fatal decode notes that must not be discarded.
    pub(crate) warnings: Vec<&'static str>,
}

struct Substitution {
    kind: u8,
    start: usize,
    len: usize,
}

struct Decoder<'a> {
    chunk: &'a [u8],
    budget: u32,
    path: Vec<String>,
    data_name: Option<String>,
    event_data_chars: usize,
    out: DecodedEvent,
    /// When false, EventData / optional System slots are ignored (intake path).
    full: bool,
}

/// Decode one record's binary XML for intake (System subset only).
pub(super) fn decode_system(chunk: &[u8], start: usize, end: usize) -> Result<SystemFields> {
    Ok(decode_event(chunk, start, end, false)?.system)
}

/// Decode one record's binary XML for normalization (`full = true`) or intake.
pub(crate) fn decode_event(
    chunk: &[u8],
    start: usize,
    end: usize,
    full: bool,
) -> Result<DecodedEvent> {
    let mut decoder = Decoder {
        chunk,
        budget: TOKEN_BUDGET,
        path: Vec::new(),
        data_name: None,
        event_data_chars: 0,
        out: DecodedEvent::default(),
        full,
    };
    decoder.fragment(start, end, &[], false, 0)?;
    if !decoder.path.is_empty() {
        return Err("unbalanced binary XML elements");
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
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect())
    }

    /// Read a name reference; the name itself may be stored inline at the cursor.
    fn name(&self, at: &mut usize) -> Result<String> {
        let offset = self.u32(at)? as usize;
        let mut cursor = offset + 6;
        let chars = usize::from(self.u16(&mut cursor)?);
        self.bytes(cursor, chars * 2)?;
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
                    if self.in_data_element() && attribute.as_deref() == Some("Name") {
                        // Name is handled when the attribute value is read.
                    }
                    self.path.push(name);
                    if self.in_data_element() {
                        self.data_name = None;
                    }
                }
                0x02 => attribute = None,
                0x03 | 0x04 => {
                    attribute = None;
                    if self.path.len() <= base {
                        return Err("unbalanced binary XML elements");
                    }
                    let closed = self.path.pop();
                    if closed.as_deref() == Some("Data") {
                        self.data_name = None;
                    }
                }
                0x05 | 0x45 => {
                    let kind = self.u8(&mut at)?;
                    let len = self.inline_len(kind, &mut at)?;
                    self.value(kind, at, len, attribute.as_deref(), depth)?;
                    at += len;
                }
                0x06 | 0x46 => attribute = Some(self.name(&mut at)?),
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
            0x03 | 0x04 | 0x0d => 1,
            0x05 | 0x06 => 2,
            0x07 | 0x08 | 0x0b | 0x10 | 0x14 => 4,
            0x09 | 0x0a | 0x0c | 0x11 | 0x15 => 8,
            0x0f | 0x12 => 16,
            // SID length depends on sub-authority count; handled in render_value via substitution
            // lengths. Inline SID without an explicit length is not supported.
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

        // Data/@Name attribute value.
        if self.in_data_element() && attribute == Some("Name") {
            if kind == 0x01 {
                self.data_name = Some(self.utf16(start, len / 2)?.trim_end_matches('\0').into());
            }
            return Ok(());
        }

        if let Some(slot) = self.system_slot(attribute) {
            return self.write_system_slot(slot, kind, start, len);
        }

        if self.full && self.in_message_element() && attribute.is_none() {
            return self.write_message(kind, start, len);
        }

        if self.full && self.in_data_element() && attribute.is_none() {
            return self.write_event_data(kind, start, len);
        }

        Ok(())
    }

    fn write_system_slot(
        &mut self,
        slot: SystemSlot,
        kind: u8,
        start: usize,
        len: usize,
    ) -> Result<()> {
        if kind == 0x00 {
            return Ok(());
        }
        let text = match self.render_value(kind, start, len) {
            Ok((text, _)) => text,
            Err(err) => {
                // Intake-required slots still fail closed; optional slots warn.
                if slot.required_for_intake() {
                    return Err(err);
                }
                self.out.warnings.push(err);
                return Ok(());
            }
        };
        let Some(text) = text else {
            return Ok(());
        };
        let target = slot.target(&mut self.out.system);
        let current = target.get_or_insert_with(String::new);
        if current.len() + text.len() > MAX_FIELD_CHARS {
            return Err("System field is too long");
        }
        current.push_str(&text);
        Ok(())
    }

    fn write_message(&mut self, kind: u8, start: usize, len: usize) -> Result<()> {
        let (text, _) = self.render_value(kind, start, len)?;
        if let Some(text) = text {
            let current = self.out.rendered_message.get_or_insert_with(String::new);
            if current.len() + text.len() > MAX_FIELD_CHARS {
                return Err("rendered message is too long");
            }
            current.push_str(&text);
        }
        Ok(())
    }

    fn write_event_data(&mut self, kind: u8, start: usize, len: usize) -> Result<()> {
        if self.out.event_data.len() >= MAX_EVENT_DATA_FIELDS {
            self.out
                .warnings
                .push("event data field count limit reached");
            return Ok(());
        }
        if kind == 0x00 {
            self.out.event_data.push(EventDataField {
                name: self.data_name.clone(),
                value: None,
                encoding: EventDataEncoding::NullValue,
            });
            return Ok(());
        }
        let (text, encoding) = if let Ok(pair) = self.render_value(kind, start, len) {
            pair
        } else {
            let raw = self.bytes(start, len).unwrap_or(&[]);
            (Some(hex::encode(raw)), EventDataEncoding::Unsupported)
        };
        if let Some(ref value) = text {
            if self.event_data_chars + value.len() > MAX_EVENT_DATA_CHARS {
                return Err("event data exceeds size limit");
            }
            self.event_data_chars += value.len();
        }
        self.out.event_data.push(EventDataField {
            name: self.data_name.clone(),
            value: text,
            encoding,
        });
        Ok(())
    }

    fn render_value(
        &self,
        kind: u8,
        start: usize,
        len: usize,
    ) -> Result<(Option<String>, EventDataEncoding)> {
        let raw = self.bytes(start, len)?;
        Ok(match kind {
            0x00 => (None, EventDataEncoding::NullValue),
            0x01 => (
                Some(self.utf16(start, len / 2)?.trim_end_matches('\0').into()),
                EventDataEncoding::Utf16,
            ),
            0x02 => {
                let text = String::from_utf8_lossy(raw)
                    .trim_end_matches('\0')
                    .to_string();
                (Some(text), EventDataEncoding::Utf16)
            }
            0x03 => (
                Some((raw[0] as i8).to_string()),
                EventDataEncoding::TypedString,
            ),
            0x04 if len == 1 => (Some(raw[0].to_string()), EventDataEncoding::TypedString),
            0x0d if len == 1 => (
                Some(if raw[0] == 0 { "false" } else { "true" }.into()),
                EventDataEncoding::TypedString,
            ),
            0x05 if len == 2 => {
                let v = i16::from_le_bytes([raw[0], raw[1]]);
                (Some(v.to_string()), EventDataEncoding::TypedString)
            }
            0x06 if len == 2 => {
                let v = u16::from_le_bytes([raw[0], raw[1]]);
                (Some(v.to_string()), EventDataEncoding::TypedString)
            }
            0x07 if len == 4 => {
                let v = i32::from_le_bytes(raw.try_into().unwrap());
                (Some(v.to_string()), EventDataEncoding::TypedString)
            }
            0x08 | 0x14 if len == 4 => {
                let v = u32::from_le_bytes(raw.try_into().unwrap());
                if kind == 0x14 {
                    (Some(format!("0x{v:x}")), EventDataEncoding::TypedString)
                } else {
                    (Some(v.to_string()), EventDataEncoding::TypedString)
                }
            }
            0x09 if len == 8 => {
                let v = i64::from_le_bytes(raw.try_into().unwrap());
                (Some(v.to_string()), EventDataEncoding::TypedString)
            }
            0x0a | 0x15 if len == 8 => {
                let v = u64::from_le_bytes(raw.try_into().unwrap());
                if kind == 0x15 {
                    (Some(format!("0x{v:x}")), EventDataEncoding::TypedString)
                } else {
                    (Some(v.to_string()), EventDataEncoding::TypedString)
                }
            }
            0x0e => (Some(hex::encode(raw)), EventDataEncoding::Hex),
            0x0f if len == 16 => (Some(format_guid(raw)), EventDataEncoding::TypedString),
            0x11 if len == 8 => {
                let filetime = u64::from_le_bytes(raw.try_into().unwrap());
                (Some(filetime.to_string()), EventDataEncoding::TypedString)
            }
            0x13 => (Some(format_sid(raw)?), EventDataEncoding::TypedString),
            _ => {
                // Preserve bytes rather than inventing a display form.
                (Some(hex::encode(raw)), EventDataEncoding::Unsupported)
            }
        })
    }

    fn emit_text(&mut self, text: &str, attribute: Option<&str>) -> Result<()> {
        if self.in_data_element() && attribute == Some("Name") {
            self.data_name = Some(text.to_string());
            return Ok(());
        }
        if let Some(slot) = self.system_slot(attribute) {
            let target = slot.target(&mut self.out.system);
            let current = target.get_or_insert_with(String::new);
            if current.len() + text.len() > MAX_FIELD_CHARS {
                return Err("System field is too long");
            }
            current.push_str(text);
            return Ok(());
        }
        if self.full && self.in_message_element() && attribute.is_none() {
            let current = self.out.rendered_message.get_or_insert_with(String::new);
            if current.len() + text.len() > MAX_FIELD_CHARS {
                return Err("rendered message is too long");
            }
            current.push_str(text);
            return Ok(());
        }
        if self.full && self.in_data_element() && attribute.is_none() {
            if self.out.event_data.len() >= MAX_EVENT_DATA_FIELDS {
                self.out
                    .warnings
                    .push("event data field count limit reached");
                return Ok(());
            }
            if self.event_data_chars + text.len() > MAX_EVENT_DATA_CHARS {
                return Err("event data exceeds size limit");
            }
            self.event_data_chars += text.len();
            // Append to the last field when multiple text tokens form one value.
            if let Some(last) = self.out.event_data.last_mut() {
                if last.name == self.data_name && last.encoding == EventDataEncoding::Utf16 {
                    let value = last.value.get_or_insert_with(String::new);
                    value.push_str(text);
                    return Ok(());
                }
            }
            self.out.event_data.push(EventDataField {
                name: self.data_name.clone(),
                value: Some(text.to_string()),
                encoding: EventDataEncoding::Utf16,
            });
        }
        Ok(())
    }

    fn in_data_element(&self) -> bool {
        // Named `<Data>` children are the common case; some synthetic / compact records put
        // text directly under EventData / UserData.
        matches!(
            self.path.as_slice(),
            [event, parent]
                if event == "Event" && (parent == "EventData" || parent == "UserData")
        ) || matches!(
            self.path.as_slice(),
            [event, parent, data]
                if event == "Event"
                    && (parent == "EventData" || parent == "UserData")
                    && data == "Data"
        ) || matches!(
            self.path.as_slice(),
            [event, parent, _, data]
                if event == "Event"
                    && parent == "UserData"
                    && data == "Data"
        )
    }

    fn in_message_element(&self) -> bool {
        matches!(
            self.path.as_slice(),
            [event, name] if event == "Event" && (name == "RenderingInfo" || name == "Message")
        ) || matches!(
            self.path.as_slice(),
            [event, rendering, message]
                if event == "Event" && rendering == "RenderingInfo" && message == "Message"
        )
    }

    fn system_slot(&self, attribute: Option<&str>) -> Option<SystemSlot> {
        // Attribute values are read while the open element is still the leaf on `path`
        // (e.g. Event/System/Execution + ProcessID), so these arms must match length 3 —
        // the same shape as Provider/@Name — not a nested child element.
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

fn format_sid(raw: &[u8]) -> Result<String> {
    if raw.len() < 8 {
        return Err("SID is truncated");
    }
    let revision = raw[0];
    let count = usize::from(raw[1]);
    let needed = 8usize
        .checked_add(count.checked_mul(4).ok_or("SID count overflow")?)
        .ok_or("SID size overflow")?;
    if raw.len() < needed {
        return Err("SID is truncated");
    }
    let authority = u64::from(raw[7])
        | u64::from(raw[6]) << 8
        | u64::from(raw[5]) << 16
        | u64::from(raw[4]) << 24
        | u64::from(raw[3]) << 32
        | u64::from(raw[2]) << 40;
    let mut out = format!("S-{revision}-{authority}");
    for index in 0..count {
        let at = 8 + index * 4;
        let sub = u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Ok(out)
}
