//! Bounded decoder for the EVTX binary XML `System` element.
//!
//! Only the fields the intake manifest needs are extracted; everything else is skipped.
//! Every read is bounds-checked, nesting is capped, and each record has a token budget, so
//! hostile template graphs cannot recurse or expand without limit.

const MAX_DEPTH: u32 = 16;
const TOKEN_BUDGET: u32 = 50_000;
const MAX_FIELD_CHARS: usize = 4_096;
/// Longest name prefix kept. Every name this decoder compares is shorter, so cutting a name
/// cannot make it match, and hostile records cannot fill the element path with long names.
const MAX_NAME_CHARS: usize = 64;

type Result<T> = std::result::Result<T, &'static str>;

/// Fields read from `Event/System`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct SystemFields {
    pub(super) channel: Option<String>,
    pub(super) provider: Option<String>,
    pub(super) event_id: Option<String>,
    pub(super) level: Option<String>,
    pub(super) record_id: Option<String>,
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
    fields: SystemFields,
}

/// Decode one record's binary XML, located at `start..end` inside `chunk`.
pub(super) fn decode_system(chunk: &[u8], start: usize, end: usize) -> Result<SystemFields> {
    let mut decoder = Decoder {
        chunk,
        budget: TOKEN_BUDGET,
        path: Vec::new(),
        fields: SystemFields::default(),
    };
    decoder.fragment(start, end, &[], false, 0)?;
    if !decoder.path.is_empty() {
        return Err("unbalanced binary XML elements");
    }
    Ok(decoder.fields)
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
                    self.path.push(name);
                }
                0x02 => attribute = None,
                0x03 | 0x04 => {
                    attribute = None;
                    if self.path.len() <= base {
                        return Err("unbalanced binary XML elements");
                    }
                    self.path.pop();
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
                    self.emit(&text.to_string(), attribute.as_deref())?;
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
                    self.emit(text, attribute.as_deref())?;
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
        if kind == 0x00 || self.slot(attribute).is_none() {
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
            _ => return Err("unsupported value type in a System field"),
        };
        self.emit(text.trim_end_matches('\0'), attribute)
    }

    fn slot(&mut self, attribute: Option<&str>) -> Option<&mut Option<String>> {
        let [event, system, name] = self.path.as_slice() else {
            return None;
        };
        if event != "Event" || system != "System" {
            return None;
        }
        match (name.as_str(), attribute) {
            ("Provider", Some("Name")) => Some(&mut self.fields.provider),
            ("Channel", None) => Some(&mut self.fields.channel),
            ("EventID", None) => Some(&mut self.fields.event_id),
            ("Level", None) => Some(&mut self.fields.level),
            ("EventRecordID", None) => Some(&mut self.fields.record_id),
            _ => None,
        }
    }

    fn emit(&mut self, text: &str, attribute: Option<&str>) -> Result<()> {
        if let Some(slot) = self.slot(attribute) {
            let current = slot.get_or_insert_with(String::new);
            if current.len() + text.len() > MAX_FIELD_CHARS {
                return Err("System field is too long");
            }
            current.push_str(text);
        }
        Ok(())
    }
}
