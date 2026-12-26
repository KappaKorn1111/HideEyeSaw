//! Content-based media type detection.
//!
//! An extension only decides which validating parser examines ambiguous text. It never makes
//! content acceptable, and it never overrides a recognized signature.

use crate::types::DetectedFormat;

const EVTX_MAGIC: &[u8] = b"ElfFile\0";
const ZIP_MAGICS: [&[u8]; 3] = [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"];
const UTF16_BOMS: [&[u8]; 2] = [b"\xFF\xFE", b"\xFE\xFF"];
const SAMPLE_LEN: usize = 8_192;

/// Detect the format of `bytes`.
#[must_use]
pub fn detect_format(bytes: &[u8], extension_hint: Option<&str>) -> DetectedFormat {
    if bytes.starts_with(EVTX_MAGIC) {
        return DetectedFormat::Evtx;
    }
    if ZIP_MAGICS.iter().any(|magic| bytes.starts_with(magic)) {
        return DetectedFormat::Zip;
    }
    let sample = &bytes[..bytes.len().min(SAMPLE_LEN)];
    // UTF-16 text is routed by extension so its parser can report the unsupported encoding.
    let utf16 = UTF16_BOMS.iter().any(|bom| bytes.starts_with(bom));
    if bytes.is_empty() || (!utf16 && sample.contains(&0)) {
        return DetectedFormat::Unknown;
    }
    let start = text_start(bytes);
    if matches!(start.first(), Some(b'{' | b'[')) {
        return DetectedFormat::Json;
    }
    if start.first() == Some(&b'<') && !is_html(start) {
        return DetectedFormat::Xml;
    }
    match extension_hint.map(str::to_ascii_lowercase).as_deref() {
        Some("json") => DetectedFormat::Json,
        Some("xml") => DetectedFormat::Xml,
        Some("csv" | "tsv") => DetectedFormat::Csv,
        _ if looks_like_csv(sample) => DetectedFormat::Csv,
        _ => DetectedFormat::Unknown,
    }
}

fn is_html(start: &[u8]) -> bool {
    let head = start[..start.len().min(15)].to_ascii_lowercase();
    head.starts_with(b"<html") || head.starts_with(b"<!doctype html")
}

/// Without an extension, require the same non-zero delimiter count on every complete line.
fn looks_like_csv(sample: &[u8]) -> bool {
    let text = match std::str::from_utf8(sample) {
        Ok(text) => text,
        // The sample may end inside a character.
        Err(err) if err.error_len().is_none() => {
            std::str::from_utf8(&sample[..err.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    let Some((complete, _)) = text.rsplit_once('\n') else {
        return false;
    };
    let lines: Vec<&str> = complete.lines().filter(|line| !line.is_empty()).collect();
    lines.len() >= 2
        && [',', ';', '\t', '|'].iter().any(|delimiter| {
            let count = |line: &str| line.matches(*delimiter).count();
            let first = count(lines[0]);
            first > 0 && lines.iter().all(|line| count(line) == first)
        })
}

fn text_start(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_prefix(b"\xEF\xBB\xBF")
        .unwrap_or(bytes)
        .trim_ascii_start()
}

/// Extension from a filename, without the dot. Never trusted alone.
#[must_use]
pub fn extension_of(filename: &str) -> Option<&str> {
    let name = filename.rsplit(['/', '\\']).next()?;
    let (_, extension) = name.rsplit_once('.')?;
    (!extension.is_empty()).then_some(extension)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_win_over_extensions() {
        for (bytes, expected) in [
            (&b"ElfFile\0rest"[..], DetectedFormat::Evtx),
            (b"PK\x03\x04rest", DetectedFormat::Zip),
            (b"  {\"a\":1}", DetectedFormat::Json),
            (
                b"\xEF\xBB\xBF<?xml version=\"1.0\"?><a/>",
                DetectedFormat::Xml,
            ),
        ] {
            assert_eq!(detect_format(bytes, None), expected);
            assert_eq!(detect_format(bytes, Some("csv")), expected);
        }
    }

    #[test]
    fn extension_only_routes_text() {
        assert_eq!(detect_format(b"42", Some("JSON")), DetectedFormat::Json);
        assert_eq!(detect_format(b"a\n1\n", Some("csv")), DetectedFormat::Csv);
        assert_eq!(
            detect_format(b"MZ\0\0", Some("csv")),
            DetectedFormat::Unknown
        );
        assert_eq!(detect_format(b"", Some("json")), DetectedFormat::Unknown);
    }

    #[test]
    fn unlabelled_csv_needs_consistent_lines() {
        assert_eq!(detect_format(b"a,b\n1,2\n", None), DetectedFormat::Csv);
        assert_eq!(
            detect_format("n;v\né;2\n".as_bytes(), None),
            DetectedFormat::Csv
        );
        assert_eq!(
            detect_format(b"Dear all, hi\nregards\n", None),
            DetectedFormat::Unknown
        );
        assert_eq!(
            detect_format(b"<HTML></HTML>", None),
            DetectedFormat::Unknown
        );
    }
}
