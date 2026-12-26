//! Bounded decoder for the `System` section of EVTX binary XML.
//!
//! Offsets inside BinXml are relative to the enclosing chunk, so names and
//! template definitions are resolved against the whole chunk rather than the
//! record. Only the scalar fields listed in [`SystemFields`] are decoded; event
//! payload (`EventData` / `UserData`) is deliberately left to the raw artifact.
//!
//! The walk never recurses and each step consumes input, so work per record is
//! bounded by the chunk size.

use serde_json::Value;

const TOKEN_MORE_DATA: u8 = 0x40;
const TYPE_NULL: u8 = 0x00;
const TYPE_STRING: u8 = 0x01;
const MAX_DEPTH: usize = 32;

/// Reason a record's BinXml could not be decoded to the end of `System`.
pub(super) type BinXmlError = &'static str;

/// Scalars decoded from `Event/System`; `None` means absent or null.
#[derive(Debug, Default)]
pub(super) struct SystemFields {
    pub(super) provider: Option<Value>,
    pub(super) event_id: Option<Value>,
    pub(super) level: Option<Value>,
    pub(super) channel: Option<Value>,
    pub(super) event_record_id: Option<Value>,
}

/// Decode `System` from the BinXml fragment at `start..end` of `chunk`.
///
/// Fields found before an error are kept in `fields`.
pub(super) fn decode_system(
    chunk: &[u8],
    start: usize,
    end: usize,
    fields: &mut SystemFields,
) -> Result<(), BinXmlError> {
    let mut cursor = Cursor::new(chunk, start, end)?;
    if cursor.peek()? == 0x0f {
        cursor.skip(4)?;
    }
    if cursor.peek()? != 0x0c {
        return walk(cursor, &[], fields);
    }

    // TemplateInstance: token, reserved byte, template id, definition offset.
    cursor.skip(6)?;
    let definition = cursor.u32()? as usize;
    // Definition: next offset, GUID, data size, then the BinXml body.
    let mut header = Cursor::new(chunk, definition, chunk.len())?;
    header.skip(20)?;
    let body_len = header.u32()? as usize;
    let body = Cursor::new(
        chunk,
        header.pos,
        header.pos.checked_add(body_len).ok_or("template size")?,
    )?;
    if definition == cursor.pos {
        cursor.skip(24 + body_len)?;
    }

    let count = cursor.u32()? as usize;
    if count > cursor.remaining() / 4 {
        return Err("substitution count exceeds record");
    }
    let mut descriptors = Vec::with_capacity(count);
    for _ in 0..count {
        let size = cursor.u16()? as usize;
        let kind = cursor.u8()?;
        cursor.skip(1)?;
        descriptors.push((size, kind));
    }
    let mut values = Vec::with_capacity(count);
    for (size, kind) in descriptors {
        values.push((kind, cursor.take(size)?));
    }
    walk(body, &values, fields)
}

fn walk(
    mut cursor: Cursor<'_>,
    values: &[(u8, &[u8])],
    fields: &mut SystemFields,
) -> Result<(), BinXmlError> {
    let mut stack: Vec<String> = Vec::new();
    let mut attribute: Option<String> = None;
    loop {
        let token = cursor.u8()?;
        match token & !TOKEN_MORE_DATA {
            0x00 => return Err("BinXml ended before the System element closed"),
            0x01 => {
                // Dependency id and element size, then the name.
                cursor.skip(6)?;
                let name = cursor.name()?;
                if token & TOKEN_MORE_DATA != 0 {
                    cursor.skip(4)?;
                }
                if stack.len() >= MAX_DEPTH {
                    return Err("BinXml nesting too deep");
                }
                stack.push(name);
                attribute = None;
            }
            0x02 => attribute = None,
            0x03 | 0x04 => {
                attribute = None;
                if stack.len() == 2 && stack[1] == "System" {
                    return Ok(());
                }
                stack.pop().ok_or("unbalanced BinXml element")?;
            }
            0x05 => {
                if cursor.u8()? != TYPE_STRING {
                    return Err("unsupported literal BinXml value type");
                }
                let chars = cursor.u16()? as usize;
                let text = utf16(cursor.take(chars * 2)?)?;
                assign(fields, &stack, attribute.as_deref(), Value::String(text))?;
            }
            0x06 => attribute = Some(cursor.name()?),
            // Fragment header: version and flags.
            0x0f => cursor.skip(3)?,
            0x0d | 0x0e => {
                let index = cursor.u16()? as usize;
                cursor.skip(1)?;
                let (kind, raw) = *values.get(index).ok_or("substitution index out of range")?;
                if slot(fields, &stack, attribute.as_deref()).is_some() {
                    let value = scalar(kind, raw)?;
                    if !value.is_null() {
                        assign(fields, &stack, attribute.as_deref(), value)?;
                    }
                }
            }
            _ => return Err("unsupported BinXml token in System"),
        }
    }
}

fn slot<'f>(
    fields: &'f mut SystemFields,
    stack: &[String],
    attribute: Option<&str>,
) -> Option<&'f mut Option<Value>> {
    let [event, system, element] = stack else {
        return None;
    };
    if event != "Event" || system != "System" {
        return None;
    }
    match (element.as_str(), attribute) {
        ("Provider", Some("Name")) => Some(&mut fields.provider),
        ("EventID", None) => Some(&mut fields.event_id),
        ("Level", None) => Some(&mut fields.level),
        ("Channel", None) => Some(&mut fields.channel),
        ("EventRecordID", None) => Some(&mut fields.event_record_id),
        _ => None,
    }
}

fn assign(
    fields: &mut SystemFields,
    stack: &[String],
    attribute: Option<&str>,
    value: Value,
) -> Result<(), BinXmlError> {
    let numeric = attribute.is_none() && stack.last().is_some_and(|name| name != "Channel");
    let Some(field) = slot(fields, stack, attribute) else {
        return Ok(());
    };
    if field.is_some() {
        return Err("repeated System field");
    }
    *field = Some(match (numeric, value) {
        (true, Value::String(text)) => text
            .parse::<u64>()
            .map(Value::from)
            .map_err(|_| "non-numeric System field")?,
        (true, value @ Value::Number(_)) | (false, value @ Value::String(_)) => value,
        _ => return Err("System field has an unexpected value type"),
    });
    Ok(())
}

/// Decode a typed substitution value used by a `System` field.
fn scalar(kind: u8, raw: &[u8]) -> Result<Value, BinXmlError> {
    if raw.is_empty() {
        return Ok(Value::Null);
    }
    match (kind, raw) {
        (TYPE_NULL, _) => Ok(Value::Null),
        (TYPE_STRING, _) => utf16(raw).map(Value::String),
        (0x04, [value]) => Ok(Value::from(*value)),
        (0x06, &[a, b]) => Ok(Value::from(u16::from_le_bytes([a, b]))),
        (0x08 | 0x14, &[a, b, c, d]) => Ok(Value::from(u32::from_le_bytes([a, b, c, d]))),
        (0x0a | 0x15, _) => raw
            .try_into()
            .map(|bytes| Value::from(u64::from_le_bytes(bytes)))
            .map_err(|_| "substitution size does not match its type"),
        (0x04 | 0x06 | 0x08 | 0x14, _) => Err("substitution size does not match its type"),
        _ => Err("unsupported substitution value type"),
    }
}

fn utf16(raw: &[u8]) -> Result<String, BinXmlError> {
    if raw.len() % 2 != 0 {
        return Err("odd UTF-16 length");
    }
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = units
        .iter()
        .rposition(|&unit| unit != 0)
        .map_or(0, |i| i + 1);
    String::from_utf16(&units[..end]).map_err(|_| "invalid UTF-16")
}

/// Bounds-checked reader over `pos..end` of a chunk.
struct Cursor<'a> {
    chunk: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(chunk: &'a [u8], pos: usize, end: usize) -> Result<Self, BinXmlError> {
        if pos > end || end > chunk.len() {
            return Err("BinXml offset outside chunk");
        }
        Ok(Self { chunk, pos, end })
    }

    fn remaining(&self) -> usize {
        self.end - self.pos
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], BinXmlError> {
        if len > self.remaining() {
            return Err("truncated BinXml");
        }
        let raw = &self.chunk[self.pos..self.pos + len];
        self.pos += len;
        Ok(raw)
    }

    fn skip(&mut self, len: usize) -> Result<(), BinXmlError> {
        self.take(len).map(|_| ())
    }

    fn peek(&self) -> Result<u8, BinXmlError> {
        if self.remaining() == 0 {
            return Err("truncated BinXml");
        }
        Ok(self.chunk[self.pos])
    }

    fn u8(&mut self) -> Result<u8, BinXmlError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, BinXmlError> {
        let raw = self.take(2)?;
        Ok(u16::from_le_bytes([raw[0], raw[1]]))
    }

    fn u32(&mut self) -> Result<u32, BinXmlError> {
        let raw = self.take(4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    /// Read a name reference; the name is stored inline on first use in a chunk.
    fn name(&mut self) -> Result<String, BinXmlError> {
        let offset = self.u32()? as usize;
        // Name: next offset, hash, character count, UTF-16 text, terminator.
        let mut name = Cursor::new(self.chunk, offset, self.chunk.len())?;
        name.skip(6)?;
        let chars = name.u16()? as usize;
        let text = utf16(name.take(chars * 2)?)?;
        name.skip(2)?;
        if offset == self.pos {
            self.skip(name.pos - offset)?;
        }
        Ok(text)
    }
}
