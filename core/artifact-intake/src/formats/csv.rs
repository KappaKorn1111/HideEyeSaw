//! Safe CSV intake — formulas treated as data; neutralization only on export.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{note_projection, ParseContext, ParseOutcome, MAX_PROJECTED_RECORDS};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use csv::{ReaderBuilder, StringRecord};
use serde_json::{json, Map, Value};

/// Rows with a wrong column count listed individually before only a total is given.
const MAX_LISTED_ROWS: u32 = 100;

/// Detect a delimiter from a sample, preferring caller config then heuristics.
#[must_use]
pub fn detect_delimiter(sample: &[u8], configured: Option<u8>) -> u8 {
    if let Some(d) = configured {
        return d;
    }
    let text = String::from_utf8_lossy(&sample[..sample.len().min(4096)]);
    let mut counts = [(b',', 0_u32), (b';', 0), (b'\t', 0), (b'|', 0)];
    for line in text.lines().take(10) {
        for (delim, count) in &mut counts {
            *count = count.saturating_add(line.bytes().filter(|b| b == delim).count() as u32);
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map_or(b',', |(d, _)| d)
}

/// Whether a field looks formula-like for spreadsheet export neutralization.
///
/// A leading `-` is formula-like only when not a legitimate negative number.
#[must_use]
pub fn is_formula_like(value: &str) -> bool {
    let trimmed = value.trim_start();
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    match first {
        '=' | '+' | '@' => true,
        '-' => {
            // Legitimate negative number: -123 or -123.45
            let rest = &trimmed[1..];
            if rest.is_empty() {
                return true;
            }
            !rest
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.' || c == ',')
                || rest.starts_with('.') && rest[1..].chars().any(|c| !c.is_ascii_digit())
                || {
                    // If it contains letters or formula operators beyond a number, treat as formula-like.
                    rest.chars()
                        .any(|c| c.is_ascii_alphabetic() || c == '(' || c == '+')
                }
        }
        _ => false,
    }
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
    let mut warnings = Vec::new();
    ctx.check_timeout()?;
    if std::str::from_utf8(bytes).is_err() {
        return Err(IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            "CSV content is not valid UTF-8",
        ));
    }

    let delimiter = detect_delimiter(bytes, configured_delimiter);
    preflight_csv_quotes(bytes)?;
    let mut reader = ReaderBuilder::new()
        .delimiter(delimiter)
        .flexible(true)
        .quoting(true)
        .from_reader(bytes);

    let headers = reader
        .headers()
        .map_err(|err| {
            IntakeError::quarantine(
                QuarantineReason::MalformedCsv,
                format!("CSV header error: {err}"),
            )
        })?
        .clone();

    if headers.len() > ctx.limits.max_csv_column_count as usize {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::EntryLimitExceeded,
            "CSV columns exceed max_csv_column_count",
            "max_csv_column_count",
        ));
    }

    for (idx, header) in headers.iter().enumerate() {
        check_field_length(header, 0, idx, ctx)?;
    }
    let columns = column_keys(&headers, &mut warnings);

    let expected_cols = headers.len();
    let mut row_count = 0_u32;
    let mut inconsistent_rows = 0_u32;
    let mut formula_count = 0_u32;
    let mut negative_numeric_count = 0_u32;
    let mut records: Vec<Map<String, Value>> = Vec::new();

    for result in reader.records() {
        ctx.check_timeout()?;
        let record: StringRecord = result.map_err(|err| {
            let msg = err.to_string();
            if msg.contains("quote") || msg.contains("UTF") {
                IntakeError::quarantine(
                    QuarantineReason::MalformedCsv,
                    format!("CSV malformed row: {msg}"),
                )
            } else {
                IntakeError::quarantine(
                    QuarantineReason::MalformedCsv,
                    format!("CSV parse error: {msg}"),
                )
            }
        })?;
        row_count = row_count.saturating_add(1);
        if row_count > ctx.limits.max_csv_row_count {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                "CSV rows exceed max_csv_row_count",
                "max_csv_row_count",
            ));
        }
        if record.len() > ctx.limits.max_csv_column_count as usize {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::EntryLimitExceeded,
                "CSV row columns exceed max_csv_column_count",
                "max_csv_column_count",
            ));
        }
        if record.len() != expected_cols {
            inconsistent_rows += 1;
            if inconsistent_rows <= MAX_LISTED_ROWS {
                warnings.push(format!(
                    "inconsistent column count at row {row_count}: expected {expected_cols}, got {}",
                    record.len()
                ));
            }
        }
        let project = records.len() < MAX_PROJECTED_RECORDS;
        let mut row_map = Map::new();
        for (idx, field) in record.iter().enumerate() {
            check_field_length(field, row_count, idx, ctx)?;
            if is_formula_like(field) {
                formula_count = formula_count.saturating_add(1);
            } else if field.trim_start().starts_with('-')
                && field
                    .trim()
                    .chars()
                    .skip(1)
                    .all(|c| c.is_ascii_digit() || c == '.')
            {
                negative_numeric_count = negative_numeric_count.saturating_add(1);
            }
            if project {
                let key = columns
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("col_{idx}"));
                ctx.account_memory((key.len() + field.len()) as u64, "csv_record")?;
                // Store raw field value — never mutate evidence for formula safety.
                row_map.insert(key, Value::String(field.to_string()));
            }
        }
        if project {
            records.push(row_map);
        }
    }

    if inconsistent_rows > MAX_LISTED_ROWS {
        warnings.push(format!(
            "{inconsistent_rows} rows have an inconsistent column count; first {MAX_LISTED_ROWS} listed"
        ));
    }
    if formula_count > 0 {
        warnings.push(format!(
            "{formula_count} formula-like field(s) preserved as data; neutralize only on export"
        ));
    }

    note_projection(&mut manifest, records.len(), u64::from(row_count));
    manifest
        .format_metadata
        .insert("inconsistent_rows".into(), json!(inconsistent_rows));
    manifest.format_metadata.insert(
        "delimiter".into(),
        Value::String((delimiter as char).to_string()),
    );
    manifest
        .format_metadata
        .insert("encoding".into(), Value::String("utf-8".into()));
    manifest
        .format_metadata
        .insert("row_count".into(), json!(row_count));
    manifest
        .format_metadata
        .insert("column_count".into(), json!(expected_cols as u64));
    manifest
        .format_metadata
        .insert("formula_like_fields".into(), json!(formula_count));
    manifest.format_metadata.insert(
        "legitimate_negative_numeric_fields".into(),
        json!(negative_numeric_count),
    );
    manifest
        .format_metadata
        .insert("raw_evidence_mutated".into(), Value::Bool(false));
    manifest.format_metadata.insert(
        "export_neutralization".into(),
        Value::String("prefix_single_quote_when_formula_like".into()),
    );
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

fn check_field_length(
    field: &str,
    row: u32,
    column: usize,
    ctx: &ParseContext<'_>,
) -> Result<(), IntakeError> {
    if field.len() > ctx.limits.max_csv_field_length as usize {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            format!("CSV field length exceeded at row {row} col {column}"),
            "max_csv_field_length",
        ));
    }
    Ok(())
}

/// Record keys per column; repeated headers are suffixed so no value is dropped.
fn column_keys(headers: &StringRecord, warnings: &mut Vec<String>) -> Vec<String> {
    let mut keys: Vec<String> = Vec::with_capacity(headers.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut repeated = false;
    for (idx, header) in headers.iter().enumerate() {
        let mut key = header.to_string();
        while !seen.insert(key.clone()) {
            repeated = true;
            key = format!("{key}#{idx}");
        }
        keys.push(key);
    }
    if repeated {
        warnings.push("repeated CSV header names were suffixed in normalized records".into());
    }
    keys
}

/// Reject unclosed quoted fields before the streaming CSV reader can soft-accept them.
fn preflight_csv_quotes(bytes: &[u8]) -> Result<(), IntakeError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        IntakeError::quarantine(QuarantineReason::InvalidEncoding, "CSV UTF-8 preflight")
    })?;
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                chars.next(); // escaped quote
            } else {
                in_quotes = !in_quotes;
            }
        }
    }
    if in_quotes {
        return Err(IntakeError::quarantine(
            QuarantineReason::MalformedCsv,
            "unclosed quoted CSV field",
        ));
    }
    Ok(())
}
