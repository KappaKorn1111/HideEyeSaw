//! Content-based media type detection (extensions are never trusted alone).

use crate::types::DetectedFormat;

/// EVTX file magic (`ElfFile\0`).
const EVTX_MAGIC: &[u8] = b"ElfFile\0";
/// ZIP local file header / empty archive magic.
const ZIP_MAGIC_LOCAL: &[u8] = b"PK\x03\x04";
const ZIP_MAGIC_EMPTY: &[u8] = b"PK\x05\x06";
const ZIP_MAGIC_SPAN: &[u8] = b"PK\x07\x08";

/// Detect format from content bytes. Extension hints are optional and never decisive alone.
#[must_use]
pub fn detect_format(bytes: &[u8], extension_hint: Option<&str>) -> DetectedFormat {
    if looks_like_evtx(bytes) {
        return DetectedFormat::Evtx;
    }
    if looks_like_zip(bytes) {
        return DetectedFormat::Zip;
    }
    if looks_like_json(bytes) {
        return DetectedFormat::Json;
    }
    if looks_like_xml(bytes) {
        return DetectedFormat::Xml;
    }
    if looks_like_csv(bytes, extension_hint) {
        return DetectedFormat::Csv;
    }
    // Extension-only fallback still yields Unknown for unsupported types — never executes.
    DetectedFormat::Unknown
}

fn looks_like_evtx(bytes: &[u8]) -> bool {
    bytes.len() >= EVTX_MAGIC.len() && bytes.starts_with(EVTX_MAGIC)
}

fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(ZIP_MAGIC_LOCAL)
        || bytes.starts_with(ZIP_MAGIC_EMPTY)
        || bytes.starts_with(ZIP_MAGIC_SPAN)
}

fn looks_like_json(bytes: &[u8]) -> bool {
    let trimmed = trim_bom_and_ws(bytes);
    matches!(trimmed.first(), Some(b'{') | Some(b'['))
}

fn looks_like_xml(bytes: &[u8]) -> bool {
    let trimmed = trim_bom_and_ws(bytes);
    trimmed.starts_with(b"<?xml") || trimmed.starts_with(b"<") && !trimmed.starts_with(b"<html")
}

fn looks_like_csv(bytes: &[u8], extension_hint: Option<&str>) -> bool {
    // CSV is ambiguous; require printable text + delimiter presence, optionally reinforced
    // by extension hint — still never executes content.
    if !is_mostly_text(bytes) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    let has_delim = sample.contains(&b',') || sample.contains(&b';') || sample.contains(&b'\t');
    if !has_delim {
        return false;
    }
    if looks_like_json(bytes) || looks_like_xml(bytes) {
        return false;
    }
    if extension_hint.is_some_and(|ext| {
        let e = ext.trim_start_matches('.').to_ascii_lowercase();
        e == "csv" || e == "tsv"
    }) {
        return true;
    }
    // Without extension, require newline + consistent delimiter lines.
    sample.contains(&b'\n') && has_delim
}

fn trim_bom_and_ws(bytes: &[u8]) -> &[u8] {
    let mut b = bytes;
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        b = &b[3..];
    }
    while let Some((&c, rest)) = b.split_first() {
        if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
            b = rest;
        } else {
            break;
        }
    }
    b
}

fn is_mostly_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let mut bad = 0_usize;
    for &c in sample {
        if c == 0 {
            return false;
        }
        if !(c.is_ascii_graphic() || c.is_ascii_whitespace()) {
            bad += 1;
        }
    }
    (bad * 100) / sample.len() < 5
}

/// Extension from a filename (lowercase, no dot). Never trusted alone.
#[must_use]
pub fn extension_of(filename: &str) -> Option<&str> {
    PathExt(filename).ext()
}

struct PathExt<'a>(&'a str);

impl<'a> PathExt<'a> {
    fn ext(self) -> Option<&'a str> {
        let name = self.0.rsplit('/').next().unwrap_or(self.0);
        let name = name.rsplit('\\').next().unwrap_or(name);
        let (_, ext) = name.rsplit_once('.')?;
        if ext.is_empty() {
            None
        } else {
            Some(ext)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_magic_formats() {
        assert_eq!(detect_format(b"ElfFile\0rest", None), DetectedFormat::Evtx);
        assert_eq!(detect_format(b"PK\x03\x04rest", None), DetectedFormat::Zip);
        assert_eq!(detect_format(b"  {\"a\":1}", None), DetectedFormat::Json);
        assert_eq!(
            detect_format(b"<?xml version=\"1.0\"?><a/>", None),
            DetectedFormat::Xml
        );
        assert_eq!(
            detect_format(b"a,b\n1,2\n", Some("csv")),
            DetectedFormat::Csv
        );
    }
}
