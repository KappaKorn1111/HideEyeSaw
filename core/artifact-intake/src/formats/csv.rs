//! Safe CSV intake — formulas treated as data; neutralization only on export.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::manifest::IntakeManifest;
use crate::types::ValidationStatus;
use csv::{ReaderBuilder, StringRecord};
use serde_json::{json, Map, Value};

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
    if bytes.len() as u64 > ctx.limits.max_file_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "CSV exceeds max_file_size_bytes",
            "max_file_size_bytes",
        ));
    }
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

    let expected_cols = headers.len();
    let mut row_count = 0_u32;
    let mut formula_count = 0_u32;
    let mut negative_numeric_count = 0_u32;
    let mut records: Vec<Map<String, Value>> = Vec::new();

    ctx.account_memory(bytes.len() as u64, "csv_input_buffer")?;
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
        if expected_cols > 0 && record.len() != expected_cols {
            warnings.push(format!(
                "inconsistent column count at row {row_count}: expected {expected_cols}, got {}",
                record.len()
            ));
        }
        let mut row_map = Map::new();
        for (idx, field) in record.iter().enumerate() {
            if field.len() > ctx.limits.max_csv_field_length as usize {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::SizeLimitExceeded,
                    format!("CSV field length exceeded at row {row_count} col {idx}"),
                    "max_csv_field_length",
                ));
            }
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
            let key = headers
                .get(idx)
                .map_or_else(|| format!("col_{idx}"), str::to_string);
            // Store raw field value — never mutate evidence for formula safety.
            row_map.insert(key, Value::String(field.to_string()));
        }
        if (records.len() as u32) < ctx.limits.max_manifest_entry_count.min(256) {
            records.push(row_map);
        }
    }

    if formula_count > 0 {
        warnings.push(format!(
            "{formula_count} formula-like field(s) preserved as data; neutralize only on export"
        ));
    }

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
    manifest.warnings.append(&mut warnings.clone());
    Ok(ParseOutcome {
        manifest,
        records,
        warnings,
    })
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
