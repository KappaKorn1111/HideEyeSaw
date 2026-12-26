//! Safe JSON intake with depth/size/duplicate-key protections.

use crate::error::{IntakeError, QuarantineReason};
use crate::formats::{ParseContext, ParseOutcome};
use crate::limits::IntakeLimits;
use crate::manifest::{mark_inferred, IntakeManifest};
use crate::types::ValidationStatus;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

/// Parse JSON bytes under resource limits.
///
/// Duplicate keys are detected and recorded as warnings (never silently discarded).
/// Values are never interpreted as commands or followed as URLs.
///
/// # Errors
/// Returns quarantine/reject errors for malformed or limit-exceeding JSON.
pub fn parse_json(
    bytes: &[u8],
    mut manifest: IntakeManifest,
    ctx: &ParseContext<'_>,
) -> Result<ParseOutcome, IntakeError> {
    let mut warnings = Vec::new();
    ctx.check_timeout()?;
    ctx.account_memory(bytes.len() as u64, "json_input_buffer")?;
    if std::str::from_utf8(bytes).is_err() {
        return Err(IntakeError::quarantine(
            QuarantineReason::InvalidEncoding,
            "JSON content is not valid UTF-8",
        ));
    }
    if bytes.len() as u64 > ctx.limits.max_file_size_bytes {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::SizeLimitExceeded,
            "JSON exceeds max_file_size_bytes",
            "max_file_size_bytes",
        ));
    }

    let (value, dup_paths) = parse_with_duplicate_detection(bytes, ctx.limits)?;
    for path in &dup_paths {
        warnings.push(format!(
            "duplicate JSON key retained last-write semantics at path: {path}"
        ));
    }
    if !dup_paths.is_empty() {
        manifest.format_metadata.insert(
            "duplicate_key_behavior".into(),
            Value::String("detected; serde_json last-write-wins; keys recorded in warnings".into()),
        );
        mark_inferred(&mut manifest.format_metadata, "duplicate_key_behavior");
    }

    let mut records = Vec::new();
    match &value {
        Value::Object(map) => {
            records.push(map.clone());
            manifest
                .format_metadata
                .insert("root_kind".into(), Value::String("object".into()));
            manifest
                .format_metadata
                .insert("root_key_count".into(), Value::from(map.len() as u64));
        }
        Value::Array(items) => {
            manifest
                .format_metadata
                .insert("root_kind".into(), Value::String("array".into()));
            manifest
                .format_metadata
                .insert("root_array_length".into(), Value::from(items.len() as u64));
            for (idx, item) in items.iter().enumerate() {
                if records.len() as u32 >= ctx.limits.max_manifest_entry_count {
                    warnings.push(format!(
                        "JSON array record projection truncated at {}",
                        ctx.limits.max_manifest_entry_count
                    ));
                    break;
                }
                if let Value::Object(map) = item {
                    records.push(map.clone());
                } else {
                    let mut wrapper = Map::new();
                    wrapper.insert("index".into(), Value::from(idx as u64));
                    wrapper.insert("value".into(), item.clone());
                    records.push(wrapper);
                }
            }
        }
        other => {
            warnings.push(format!(
                "unexpected JSON root type: {}",
                json_type_name(other)
            ));
            manifest.format_metadata.insert(
                "root_kind".into(),
                Value::String(json_type_name(other).into()),
            );
        }
    }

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

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn parse_with_duplicate_detection(
    bytes: &[u8],
    limits: &IntakeLimits,
) -> Result<(Value, Vec<String>), IntakeError> {
    // First parse with serde_json for structural validity, then walk for limits + dups.
    let value: Value = serde_json::from_slice(bytes).map_err(|err| {
        IntakeError::quarantine(
            QuarantineReason::MalformedJson,
            format!("malformed JSON: {err}"),
        )
    })?;
    let mut dups = Vec::new();
    walk_limits(&value, 0, limits, "", &mut dups)?;
    // Duplicate-key detection via raw token scan (serde_json collapses duplicates).
    dups.extend(scan_duplicate_keys(bytes, limits)?);
    dups.sort();
    dups.dedup();
    Ok((value, dups))
}

fn walk_limits(
    value: &Value,
    depth: u32,
    limits: &IntakeLimits,
    path: &str,
    dups: &mut Vec<String>,
) -> Result<(), IntakeError> {
    let _ = dups;
    if depth > limits.max_json_nesting_depth {
        return Err(IntakeError::quarantine_rule(
            QuarantineReason::RecursionLimitExceeded,
            "JSON nesting exceeds max_json_nesting_depth",
            "max_json_nesting_depth",
        ));
    }
    match value {
        Value::String(s) => {
            if s.len() > limits.max_json_string_length as usize {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::SizeLimitExceeded,
                    "JSON string exceeds max_json_string_length",
                    "max_json_string_length",
                ));
            }
        }
        Value::Array(items) => {
            if items.len() > limits.max_json_array_length as usize {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::EntryLimitExceeded,
                    "JSON array exceeds max_json_array_length",
                    "max_json_array_length",
                ));
            }
            for (i, item) in items.iter().enumerate() {
                let child = format!("{path}[{i}]");
                walk_limits(item, depth + 1, limits, &child, dups)?;
            }
        }
        Value::Object(map) => {
            if map.len() > limits.max_json_object_key_count as usize {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::EntryLimitExceeded,
                    "JSON object exceeds max_json_object_key_count",
                    "max_json_object_key_count",
                ));
            }
            for (key, item) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                walk_limits(item, depth + 1, limits, &child, dups)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Scan raw JSON text for duplicate object keys at the same nesting level.
fn scan_duplicate_keys(bytes: &[u8], limits: &IntakeLimits) -> Result<Vec<String>, IntakeError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| IntakeError::quarantine(QuarantineReason::InvalidEncoding, "invalid UTF-8"))?;
    let mut dups = Vec::new();
    let mut stack: Vec<BTreeSet<String>> = Vec::new();
    let mut chars = text.chars().peekable();
    let mut depth = 0_u32;
    while let Some(c) = chars.next() {
        match c {
            '{' => {
                depth = depth.saturating_add(1);
                if depth > limits.max_json_nesting_depth {
                    return Err(IntakeError::quarantine_rule(
                        QuarantineReason::RecursionLimitExceeded,
                        "JSON nesting exceeds max_json_nesting_depth",
                        "max_json_nesting_depth",
                    ));
                }
                stack.push(BTreeSet::new());
            }
            '}' => {
                stack.pop();
                depth = depth.saturating_sub(1);
            }
            '"' => {
                let key = read_json_string(&mut chars)?;
                // Peek for colon => object key
                skip_ws(&mut chars);
                if chars.peek() == Some(&':') {
                    if let Some(set) = stack.last_mut() {
                        if !set.insert(key.clone()) {
                            dups.push(key);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(dups)
}

fn read_json_string(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<String, IntakeError> {
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Ok(out),
            '\\' => {
                let Some(esc) = chars.next() else {
                    return Err(IntakeError::quarantine(
                        QuarantineReason::MalformedJson,
                        "invalid string escape",
                    ));
                };
                match esc {
                    '"' | '\\' | '/' => out.push(esc),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::new();
                        for _ in 0..4 {
                            let Some(h) = chars.next() else {
                                return Err(IntakeError::quarantine(
                                    QuarantineReason::MalformedJson,
                                    "invalid unicode escape",
                                ));
                            };
                            hex.push(h);
                        }
                        let code = u16::from_str_radix(&hex, 16).map_err(|_| {
                            IntakeError::quarantine(
                                QuarantineReason::MalformedJson,
                                "invalid unicode escape",
                            )
                        })?;
                        if let Some(ch) = char::from_u32(u32::from(code)) {
                            out.push(ch);
                        } else {
                            out.push(char::REPLACEMENT_CHARACTER);
                        }
                    }
                    _ => {
                        return Err(IntakeError::quarantine(
                            QuarantineReason::MalformedJson,
                            "invalid string escape",
                        ));
                    }
                }
            }
            other => out.push(other),
        }
    }
    Err(IntakeError::quarantine(
        QuarantineReason::MalformedJson,
        "unclosed string",
    ))
}

fn skip_ws(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while matches!(chars.peek(), Some(' ' | '\t' | '\n' | '\r')) {
        chars.next();
    }
}
