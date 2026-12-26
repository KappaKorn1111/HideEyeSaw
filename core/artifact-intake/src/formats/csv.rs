//! Safe CSV intake — formulas treated as data; neutralization only on export.

use super::{check_file_size, ParseContext, ParseOutcome, RecordLog, WarningLog};
use crate::error::{IntakeError, QuarantineReason};
use crate::manifest::{mark_inferred, IntakeManifest};
use csv::ReaderBuilder;
use serde_json::{json, Map, Value};

const DELIMITERS: [u8; 4] = [b',', b';', b'\t', b'|'];

/// Choose a delimiter from the first lines, ignoring delimiters inside quotes.
///
/// Falls back to a comma when no candidate occurs, as in a single-column file.
#[must_use]
pub fn detect_delimiter(sample: &[u8]) -> u8 {
    let mut counts = [0_u32; DELIMITERS.len()];
    let mut quoted = false;
    let mut lines = 0;
    for byte in sample.iter().take(4_096) {
        match byte {
            b'"' => quoted = !quoted,
            b'\n' if !quoted => {
                lines += 1;
                if lines == 10 {
                    break;
                }
            }
            _ if !quoted => {
                if let Some(index) = DELIMITERS.iter().position(|d| d == byte) {
                    counts[index] += 1;
                }
            }
            _ => {}
        }
    }
    let mut best = 0;
    for index in 1..counts.len() {
        if counts[index] > counts[best] {
            best = index;
        }
    }
    DELIMITERS[best]
}

/// Whether a field looks formula-like for spreadsheet export neutralization.
///
/// A leading `-` is formula-like only when the field is not a plain negative number.
#[must_use]
pub fn is_formula_like(value: &str) -> bool {
    if value.starts_with(['\t', '\r']) {
        return true;
    }
    let trimmed = value.trim();
    match trimmed.chars().next() {
        Some('=' | '+' | '@') => true,
        Some('-') => !is_negative_number(trimmed),
        _ => false,
    }
}

fn is_negative_number(text: &str) -> bool {
    text.strip_prefix('-').is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_ascii_digit() || c == '.')
            && rest.replace(',', "").parse::<f64>().is_ok()
    })
}

/// Neutralize a formula-like value for display/export only (never mutates raw evidence).
#[must_use]
pub fn neutralize_for_export(value: &str) -> String {
    if is_formula_like(value) {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

/// Parse CSV under limits. Raw evidence is preserved exactly; formulas are not executed.
///
/// # Errors
/// Returns quarantine errors for malformed or limit-exceeding CSV.
pub fn parse_csv(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
    configured_delimiter: Option<u8>,
) -> Result<ParseOutcome, IntakeError> {
    check_file_size(bytes, ctx.limits)?;
    let mut warnings = WarningLog::default();
    if std::str::from_utf8(bytes).is_err() {
        return Err(IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            "CSV content is not valid UTF-8",
        ));
    }
    let (body, encoding) = bytes
        .strip_prefix(b"\xEF\xBB\xBF")
        .map_or((bytes, "utf-8"), |rest| (rest, "utf-8-bom"));
    let delimiter = match configured_delimiter {
        Some(d) if !d.is_ascii() || matches!(d, b'"' | b'\r' | b'\n' | 0) => {
            return Err(IntakeError::Malformed(
                "invalid CSV delimiter setting".into(),
            ))
        }
        Some(d) => d,
        None => detect_delimiter(body),
    };
    let stray_quotes = check_quoting(body, delimiter)?;
    if stray_quotes > 0 {
        warnings.push(format!(
            "{stray_quotes} unquoted fields contain a quote character"
        ));
    }

    let mut reader = ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .has_headers(false)
        .from_reader(body);
    let limits = ctx.limits;
    let mut columns: Vec<String> = Vec::new();
    let mut rows = 0_u32;
    let mut formulas = 0_u64;
    let mut negatives = 0_u64;
    let mut records = RecordLog::new(*ctx);

    for (index, row) in reader.records().enumerate() {
        ctx.guard.check_time()?;
        let row = row.map_err(|_| malformed(format!("CSV row {index} could not be read")))?;
        if row.len() > limits.max_csv_column_count as usize {
            return Err(limit(
                QuarantineReason::EntryLimitExceeded,
                "max_csv_column_count",
            ));
        }
        if row
            .iter()
            .any(|f| f.len() > limits.max_csv_field_length as usize)
        {
            return Err(limit(
                QuarantineReason::SizeLimitExceeded,
                "max_csv_field_length",
            ));
        }
        for field in &row {
            if is_formula_like(field) {
                formulas += 1;
            } else if is_negative_number(field.trim()) {
                negatives += 1;
            }
        }
        if index == 0 {
            columns = row.iter().map(str::to_string).collect();
            continue;
        }
        rows += 1;
        if rows > limits.max_csv_row_count {
            return Err(limit(
                QuarantineReason::EntryLimitExceeded,
                "max_csv_row_count",
            ));
        }
        if row.len() != columns.len() {
            warnings.push(format!(
                "inconsistent column count at row {rows}: expected {}, got {}",
                columns.len(),
                row.len()
            ));
        }
        let cost = 256 + row.iter().map(|f| f.len() + 32).sum::<usize>();
        let record = Map::from_iter([
            ("row".into(), json!(rows)),
            ("fields".into(), row.iter().collect::<Value>()),
        ]);
        records.push(record, cost)?;
    }
    if formulas > 0 {
        warnings.push(format!(
            "{formulas} formula-like fields preserved as data; neutralize only on export"
        ));
    }

    let meta = &mut manifest.format_metadata;
    meta.insert("delimiter".into(), json!(char::from(delimiter).to_string()));
    meta.insert("encoding".into(), json!(encoding));
    meta.insert("row_count".into(), json!(rows));
    meta.insert("column_count".into(), json!(columns.len()));
    meta.insert("columns".into(), json!(columns));
    meta.insert("formula_like_fields".into(), json!(formulas));
    meta.insert("negative_numeric_fields".into(), json!(negatives));
    // Nothing in a CSV file declares its header row.
    mark_inferred(meta, "columns");
    if configured_delimiter.is_none() {
        mark_inferred(meta, "delimiter");
    }
    let records = records.finish(&mut warnings);
    Ok(ParseOutcome {
        manifest,
        records,
        warnings: warnings.finish(),
    })
}

/// Reject quoting the `csv` reader would silently accept; returns stray-quote count.
fn check_quoting(bytes: &[u8], delimiter: u8) -> Result<u64, IntakeError> {
    enum At {
        FieldStart,
        Unquoted { stray: bool },
        Quoted,
        AfterQuote,
    }
    let mut at = At::FieldStart;
    let mut stray_fields = 0;
    for &byte in bytes {
        let ends_field = byte == delimiter || matches!(byte, b'\r' | b'\n');
        at = match at {
            At::Quoted if byte == b'"' => At::AfterQuote,
            At::Quoted => At::Quoted,
            At::AfterQuote | At::FieldStart if byte == b'"' => At::Quoted,
            _ if ends_field => At::FieldStart,
            At::AfterQuote => return Err(malformed("text after a closing CSV quote")),
            At::Unquoted { stray: false } if byte == b'"' => {
                stray_fields += 1;
                At::Unquoted { stray: true }
            }
            At::Unquoted { stray } => At::Unquoted { stray },
            At::FieldStart => At::Unquoted { stray: false },
        };
    }
    if matches!(at, At::Quoted) {
        return Err(malformed("unclosed quoted CSV field"));
    }
    Ok(stray_fields)
}

fn malformed(detail: impl Into<String>) -> IntakeError {
    IntakeError::quarantine(QuarantineReason::MalformedCsv, detail)
}

fn limit(reason: QuarantineReason, rule: &str) -> IntakeError {
    IntakeError::quarantine_rule(reason, format!("CSV exceeds {rule}"), rule)
}
