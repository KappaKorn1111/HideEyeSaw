//! Synthetic EVTX writer using the on-disk layout Windows produces: a 4 KiB file
//! header block, 64 KiB chunks with CRC32s, a BinXml template defined inline by the
//! first record and referenced by the rest, and typed substitution arrays.

pub const FILE_HEADER_BLOCK: usize = 4_096;
pub const CHUNK_SIZE: usize = 65_536;
/// Offset of the first record from the start of its chunk.
pub const RECORDS_START: usize = 512;
/// Offset of the first record from the start of the file.
pub const FIRST_RECORD: usize = FILE_HEADER_BLOCK + RECORDS_START;

#[derive(Clone)]
pub struct Event<'a> {
    pub record_id: u64,
    pub filetime: u64,
    pub provider: &'a str,
    pub channel: &'a str,
    pub event_id: u16,
    /// `None` writes a null substitution.
    pub level: Option<u8>,
}

impl Default for Event<'_> {
    fn default() -> Self {
        Self {
            record_id: 1,
            // 2020-01-01T00:00:00.1234567Z
            filetime: 132_223_104_001_234_567,
            provider: "Synthetic-Provider",
            channel: "Synthetic/Operational",
            event_id: 4_624,
            level: Some(4),
        }
    }
}

/// Build a one-chunk log.
pub fn build(events: &[Event<'_>]) -> Vec<u8> {
    let mut chunk = vec![0_u8; RECORDS_START];
    chunk[..8].copy_from_slice(b"ElfChnk\0");
    let mut template = None;
    let mut last_record = 0;
    for event in events {
        last_record = chunk.len();
        write_record(&mut chunk, event, &mut template);
    }
    let free = chunk.len();
    assert!(free <= CHUNK_SIZE, "too many events for one chunk");
    let (first, last) = (
        events.first().map_or(0, |event| event.record_id),
        events.last().map_or(0, |event| event.record_id),
    );
    put(&mut chunk, 0x08, &1_u64.to_le_bytes());
    put(&mut chunk, 0x10, &(events.len() as u64).to_le_bytes());
    put(&mut chunk, 0x18, &first.to_le_bytes());
    put(&mut chunk, 0x20, &last.to_le_bytes());
    put(&mut chunk, 0x28, &128_u32.to_le_bytes());
    put(&mut chunk, 0x2c, &(last_record as u32).to_le_bytes());
    put(&mut chunk, 0x30, &(free as u32).to_le_bytes());
    chunk.resize(CHUNK_SIZE, 0);

    let mut file = vec![0_u8; FILE_HEADER_BLOCK];
    file[..8].copy_from_slice(b"ElfFile\0");
    put(&mut file, 0x18, &(last + 1).to_le_bytes());
    put(&mut file, 0x20, &128_u32.to_le_bytes());
    put(&mut file, 0x24, &1_u16.to_le_bytes());
    put(&mut file, 0x26, &3_u16.to_le_bytes());
    put(&mut file, 0x28, &(FILE_HEADER_BLOCK as u16).to_le_bytes());
    put(&mut file, 0x2a, &1_u16.to_le_bytes());
    file.extend(chunk);
    seal(&mut file);
    file
}

/// Recompute every checksum, so a test's damage is not masked by a CRC failure.
pub fn seal(file: &mut [u8]) {
    let header = crc32fast::hash(&file[..0x78]);
    put(file, 0x7c, &header.to_le_bytes());
    for chunk in file[FILE_HEADER_BLOCK..].chunks_exact_mut(CHUNK_SIZE) {
        let free = u32::from_le_bytes(chunk[0x30..0x34].try_into().unwrap()) as usize;
        if !(RECORDS_START..=CHUNK_SIZE).contains(&free) {
            continue;
        }
        let records = crc32fast::hash(&chunk[RECORDS_START..free]);
        put(chunk, 0x34, &records.to_le_bytes());
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&chunk[..0x78]);
        hasher.update(&chunk[0x80..RECORDS_START]);
        put(chunk, 0x7c, &hasher.finalize().to_le_bytes());
    }
}

pub fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn write_record(chunk: &mut Vec<u8>, event: &Event<'_>, template: &mut Option<u32>) {
    let start = chunk.len();
    chunk.extend(b"**\0\0\0\0\0\0");
    chunk.extend(event.record_id.to_le_bytes());
    chunk.extend(event.filetime.to_le_bytes());

    chunk.extend([0x0f, 1, 1, 0, 0x0c, 1]);
    chunk.extend(0x1234_u32.to_le_bytes());
    if let Some(offset) = template {
        chunk.extend(offset.to_le_bytes());
    } else {
        let offset = chunk.len() as u32 + 4;
        chunk.extend(offset.to_le_bytes());
        write_template(chunk);
        *template = Some(offset);
    }

    let level = event.level.map(|level| vec![level]).unwrap_or_default();
    let values = [
        (0x06, event.event_id.to_le_bytes().to_vec()),
        (if event.level.is_some() { 0x04 } else { 0x00 }, level),
        (0x0a, event.record_id.to_le_bytes().to_vec()),
        (0x01, utf16(event.channel)),
        (0x01, utf16(event.provider)),
    ];
    chunk.extend((values.len() as u32).to_le_bytes());
    for (kind, value) in &values {
        chunk.extend((value.len() as u16).to_le_bytes());
        chunk.extend([*kind, 0]);
    }
    for (_, value) in &values {
        chunk.extend(value);
    }
    chunk.push(0);

    while (chunk.len() - start + 4) % 8 != 0 {
        chunk.push(0);
    }
    let size = (chunk.len() - start + 4) as u32;
    chunk.extend(size.to_le_bytes());
    put(chunk, start + 4, &size.to_le_bytes());
}

fn write_template(chunk: &mut Vec<u8>) {
    chunk.extend(0_u32.to_le_bytes());
    chunk.extend([0x5a; 16]);
    let size_at = chunk.len();
    chunk.extend([0; 4]);
    let body = chunk.len();

    chunk.extend([0x0f, 1, 1, 0]);
    open(chunk, "Event", true);
    attribute(chunk, "xmlns");
    let namespace = "http://schemas.microsoft.com/win/2004/08/events/event";
    chunk.extend([0x05, 0x01]);
    chunk.extend((namespace.len() as u16).to_le_bytes());
    chunk.extend(utf16(namespace));
    chunk.push(0x02);
    open(chunk, "System", false);
    chunk.push(0x02);
    open(chunk, "Provider", true);
    attribute(chunk, "Name");
    substitution(chunk, 4, 0x01);
    chunk.push(0x03);
    for (name, index, kind) in [
        ("EventID", 0, 0x06),
        ("Level", 1, 0x04),
        ("EventRecordID", 2, 0x0a),
        ("Channel", 3, 0x01),
    ] {
        open(chunk, name, false);
        chunk.push(0x02);
        substitution(chunk, index, kind);
        chunk.push(0x04);
    }
    chunk.extend([0x04, 0x04, 0x00]);
    let size = (chunk.len() - body) as u32;
    put(chunk, size_at, &size.to_le_bytes());
}

/// Element size and attribute-list size are informational and left at zero.
fn open(chunk: &mut Vec<u8>, name: &str, has_attributes: bool) {
    chunk.push(if has_attributes { 0x41 } else { 0x01 });
    chunk.extend([0xff, 0xff, 0, 0, 0, 0]);
    inline_name(chunk, name);
    if has_attributes {
        chunk.extend([0; 4]);
    }
}

fn attribute(chunk: &mut Vec<u8>, name: &str) {
    chunk.push(0x06);
    inline_name(chunk, name);
}

fn inline_name(chunk: &mut Vec<u8>, name: &str) {
    let offset = chunk.len() as u32 + 4;
    chunk.extend(offset.to_le_bytes());
    chunk.extend([0; 6]);
    chunk.extend((name.len() as u16).to_le_bytes());
    chunk.extend(utf16(name));
    chunk.extend([0, 0]);
}

fn substitution(chunk: &mut Vec<u8>, index: u16, kind: u8) {
    chunk.push(0x0e);
    chunk.extend(index.to_le_bytes());
    chunk.push(kind);
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
